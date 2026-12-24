package tr.smartcity.banking;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.IntSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import tr.smartcity.common.Json;
import tr.smartcity.common.JsonException;
import tr.smartcity.common.Receipt;

/**
 * The public HTTPS API of the bank. One handler serves every path, so every
 * request passes the same gates in the same order: rate limit (429),
 * overload (503), Origin (403), route and method (404, 405), body size and
 * type (413, 415), JSON shape (400), session (401), then the operation.
 *
 * <p>Two stages. {@link #handle} runs on the server's small intake pool and
 * does only what is cheap: it asks the rate limiter and refuses with 429, or
 * hands the request to the bounded worker pool, or, when that pool's queue
 * is full, refuses with 503. Only a request that passed the limiter can take
 * a place in the worker queue, so a flood from a few addresses is turned
 * away before it can crowd legitimate requests out of that queue. All
 * parsing, hashing, database and city work happens on a worker.
 *
 * <p>Endpoints (JSON in, JSON out; amounts in minor units):
 * <pre>
 * POST /api/login    {user, password}                      200 {token, expiresInSec}
 * POST /api/logout                                         200 {ok}
 * POST /api/pay      {service, target, amount, method      200 {paymentId, state, receipt, refund}  COMMITTED
 *                     [, asset] [, txRef]}                 202 same shape                   outcome pending
 *                    optional header Idempotency-Key       409 same shape + error           RELEASED
 * GET  /api/balance                                        200 {balance, reserved, available, utilityDue}
 * GET  /api/history                                        200 {payments: [...]}
 * GET  /api/payment?id=ID                                  200 {paymentId, state, receipt, refund}
 * </pre>
 * A CRYPTO payment must carry {@code txRef}, the customer's transfer
 * reference; one reference pays once (409 {@code tx_ref_reused} after that).
 * {@code refund} is null except for a crypto payment that was settled but
 * not served ({@code DUE}) or whose settlement is unknown ({@code UNCONFIRMED}).
 * Errors are {@code {"error":"code"}} with a fixed code: never a stack
 * trace, an exception message or SQL text. The session token travels only in
 * the {@code Authorization: Bearer} header; there are no cookies, and a
 * request carrying a foreign {@code Origin} is refused, which removes the
 * cross-site request forgery vector. No response may be cached or sniffed.
 */
public final class ApiHandlers implements HttpHandler {
    private static final Pattern BEARER = Pattern.compile("Bearer [A-Za-z0-9_-]{43}");
    private static final Pattern IDEM_KEY = Pattern.compile("[A-Za-z0-9-]{8,64}");
    private static final Pattern PAYMENT_QUERY = Pattern.compile("id=([0-9a-f]{32})");
    private static final Set<String> PAY_REQUIRED = Set.of("service", "target", "amount", "method");
    private static final Set<String> PAY_ALLOWED = Set.of("service", "target", "amount", "method", "asset", "txRef");
    private static final int MAX_FIELD = 256;
    /** On a worker thread: the exchange whose request body this thread has read to its end, if any. */
    private static final ThreadLocal<HttpExchange> BODY_READ = new ThreadLocal<>();

    /** A refusal with its HTTP status and error code. */
    private static final class ApiError extends Exception {
        private static final long serialVersionUID = 1L;
        final int status;
        final String code;

        ApiError(int status, String code) {
            super(code);
            this.status = status;
            this.code = code;
        }
    }

    private final AuthService auth;
    private final PaymentService payments;
    private final RateLimiter limiter;
    private final Set<String> allowedOrigins;
    private final int maxBodyBytes;
    private final BankMetrics metrics;
    private final IntSupplier queueDepth;
    private final Executor workers;
    /** Test hook: runs on the worker thread before a request is routed. */
    volatile Runnable beforeRoute = () -> { };

    /**
     * Creates the handler.
     *
     * @param limiter the request rate limiter, or null when the profile switches it off
     * @param allowedOrigins the exact Origin values accepted from browsers
     * @param maxBodyBytes largest request body read
     * @param queueDepth reads the number of requests waiting for a worker (reported as a gauge)
     * @param workers runs the admitted requests; it must throw RejectedExecutionException when it is full
     */
    public ApiHandlers(AuthService auth, PaymentService payments, RateLimiter limiter, Set<String> allowedOrigins,
            int maxBodyBytes, BankMetrics metrics, IntSupplier queueDepth, Executor workers) {
        this.workers = workers;
        this.auth = auth;
        this.payments = payments;
        this.limiter = limiter;
        this.allowedOrigins = Set.copyOf(allowedOrigins);
        this.maxBodyBytes = maxBodyBytes;
        this.metrics = metrics;
        this.queueDepth = queueDepth;
    }

    /**
     * Admission, on an intake thread: 429 for a source over its rate, 503
     * when the worker queue is full, otherwise the request is queued for a
     * worker. Nothing of the request beyond its head has been read yet.
     */
    @Override
    public void handle(HttpExchange x) {
        boolean queued = false;
        try {
            markEmptyBodyRead(x);
            InetAddress source = x.getRemoteAddress().getAddress();
            if (limiter != null && !limiter.allow(source)) {
                metrics.count("ratelimit.drop");
                x.getResponseHeaders().set("Retry-After", "1");
                send(x, 429, Map.of("error", "rate_limited"));
                return;
            }
            try {
                workers.execute(() -> serve(x, source));
                queued = true;
            } catch (RejectedExecutionException e) {
                metrics.count("queue.shed");
                send(x, 503, Map.of("error", "overloaded"));
            }
        } catch (RuntimeException e) {
            System.err.println("banking: admission failed: " + e.getClass().getName());
            send(x, 500, Map.of("error", "internal"));
        } finally {
            if (!queued) {
                x.close();
            }
        }
    }

    /** Serves one admitted request on a worker; always answers and never lets an exception escape. */
    private void serve(HttpExchange x, InetAddress source) {
        try {
            metrics.gauge("queue.depth", queueDepth.getAsInt());
            beforeRoute.run();
            route(x, source);
        } catch (ApiError e) {
            send(x, e.status, Map.of("error", e.code));
        } catch (Throwable e) {
            // Only the exception type is logged: its message may quote input or SQL.
            System.err.println("banking: request failed: " + e.getClass().getName());
            send(x, 500, Map.of("error", "internal"));
        } finally {
            BODY_READ.remove();
            x.close();
        }
    }

    private void route(HttpExchange x, InetAddress source) throws ApiError, IOException {
        String origin = single(x, "Origin");
        if (x.getRequestHeaders().containsKey("Origin") && (origin == null || !allowedOrigins.contains(origin))) {
            throw new ApiError(403, "forbidden_origin");
        }
        String path = x.getRequestURI().getPath();
        String method = switch (path) {
            case "/api/login", "/api/logout", "/api/pay" -> "POST";
            case "/api/balance", "/api/history", "/api/payment" -> "GET";
            default -> throw new ApiError(404, "not_found");
        };
        if (!method.equals(x.getRequestMethod())) {
            throw new ApiError(405, "method_not_allowed");
        }
        switch (path) {
            case "/api/login" -> login(x, source);
            case "/api/logout" -> {
                auth.logout(bearer(x));
                send(x, 200, Map.of("ok", true));
            }
            case "/api/pay" -> pay(x);
            case "/api/balance" -> {
                PaymentService.Balance b = payments.balance(session(x));
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("balance", b.balanceMinor());
                m.put("reserved", b.reservedMinor());
                m.put("available", b.availableMinor());
                m.put("utilityDue", b.utilityDueMinor());
                send(x, 200, m);
            }
            case "/api/history" -> history(x);
            default -> payment(x);
        }
    }

    private void login(HttpExchange x, InetAddress source) throws ApiError, IOException {
        Map<String, Object> body = body(x);
        if (!body.keySet().equals(Set.of("user", "password"))) {
            throw new ApiError(400, "bad_request");
        }
        try {
            String token = auth.login(text(body, "user"), text(body, "password"), source);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("token", token);
            m.put("expiresInSec", AuthService.SESSION_MS / 1000);
            send(x, 200, m);
        } catch (AuthException e) {
            throw new ApiError(401, "invalid_credentials");
        }
    }

    private void pay(HttpExchange x) throws ApiError, IOException {
        long start = System.nanoTime();
        metrics.count("pay.offered");
        try {
            Session s = session(x);
            Map<String, Object> body = body(x);
            if (!body.keySet().containsAll(PAY_REQUIRED) || !PAY_ALLOWED.containsAll(body.keySet())
                    || !(body.get("amount") instanceof Long amount)) {
                throw new ApiError(400, "bad_request");
            }
            String key = single(x, "Idempotency-Key");
            if (x.getRequestHeaders().containsKey("Idempotency-Key")
                    && (key == null || !IDEM_KEY.matcher(key).matches())) {
                throw new ApiError(400, "bad_request");
            }
            PaymentResult r = payments.pay(s, new PaymentService.PayRequest(text(body, "service"),
                    text(body, "target"), amount, text(body, "method"), optionalText(body, "asset"),
                    optionalText(body, "txRef"), key));
            Map<String, Object> m = view(r);
            switch (r.state()) {
                case PaymentService.COMMITTED -> {
                    send(x, 200, m);
                    metrics.count("pay.ok");
                    metrics.timing("pay.latency", (System.nanoTime() - start) / 1000);
                }
                case PaymentService.RELEASED -> {
                    m.put("error", "rejected_by_city");
                    send(x, 409, m);
                    metrics.count("pay.err");
                }
                default -> send(x, 202, m); // outcome unknown yet: the client polls /api/payment
            }
        } catch (PaymentException e) {
            metrics.count("pay.err");
            throw new ApiError(e.status(), e.code());
        } catch (ApiError | RuntimeException e) {
            metrics.count("pay.err");
            throw e;
        }
    }

    private void history(HttpExchange x) throws ApiError {
        List<Object> rows = new ArrayList<>();
        for (PaymentService.HistoryEntry h : payments.history(session(x))) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("paymentId", h.paymentId());
            m.put("service", h.service());
            m.put("target", h.target());
            m.put("amount", h.amountMinor());
            m.put("method", h.method());
            m.put("state", h.state());
            m.put("createdTs", h.createdTs());
            m.put("updatedTs", h.updatedTs());
            rows.add(m);
        }
        send(x, 200, Map.of("payments", rows));
    }

    private void payment(HttpExchange x) throws ApiError {
        Session s = session(x);
        String query = x.getRequestURI().getRawQuery();
        Matcher m = query == null ? null : PAYMENT_QUERY.matcher(query);
        if (m == null || !m.matches()) {
            throw new ApiError(400, "bad_request");
        }
        PaymentResult r = payments.find(s, m.group(1)).orElseThrow(() -> new ApiError(404, "not_found"));
        send(x, 200, view(r));
    }

    // ---- request parts ----

    /** True if the request announces a body (a non-zero Content-Length or a Transfer-Encoding). */
    private static boolean declaresBody(HttpExchange x) {
        String length = x.getRequestHeaders().getFirst("Content-Length");
        return x.getRequestHeaders().containsKey("Transfer-Encoding") || (length != null && !length.equals("0"));
    }

    /**
     * The server runs with a drain amount of 0 (see BankingMain): when a
     * response is written, a connection whose request body was not read to
     * its end is closed, never read on our threads. A request without a body
     * would count as "not read" too, so its empty body is read here, before
     * anything is answered (this returns at once and reads nothing from the
     * network), which keeps its connection alive.
     */
    private static void markEmptyBodyRead(HttpExchange x) {
        if (!declaresBody(x)) {
            try {
                x.getRequestBody().read();
            } catch (IOException | RuntimeException e) {
                // Nothing to mark; at worst the connection is not reused.
            }
        }
    }

    /** The session of the bearer token; 401 for a missing, repeated, malformed, unknown or expired one. */
    private Session session(HttpExchange x) throws ApiError {
        try {
            return auth.require(bearer(x));
        } catch (AuthException e) {
            throw new ApiError(401, "unauthorized");
        }
    }

    private static String bearer(HttpExchange x) throws ApiError {
        String header = single(x, "Authorization");
        if (header == null || !BEARER.matcher(header).matches()) {
            throw new ApiError(401, "unauthorized");
        }
        return header;
    }

    /** The value of a header sent exactly once, else null. */
    private static String single(HttpExchange x, String name) {
        List<String> values = x.getRequestHeaders().get(name);
        return values != null && values.size() == 1 ? values.get(0) : null;
    }

    /** Reads and parses a JSON object body of at most the configured size. */
    private Map<String, Object> body(HttpExchange x) throws ApiError, IOException {
        String type = single(x, "Content-Type");
        if (type == null || !type.toLowerCase(java.util.Locale.ROOT).startsWith("application/json")) {
            throw new ApiError(415, "unsupported_media_type");
        }
        String length = single(x, "Content-Length");
        if (length != null && (length.length() > 9 || !length.chars().allMatch(Character::isDigit)
                || Integer.parseInt(length) > maxBodyBytes)) {
            throw new ApiError(413, "body_too_large");
        }
        byte[] raw = x.getRequestBody().readNBytes(maxBodyBytes + 1);
        if (raw.length > maxBodyBytes) {
            throw new ApiError(413, "body_too_large");
        }
        BODY_READ.set(x);
        try {
            return Json.parseObject(new String(raw, StandardCharsets.UTF_8));
        } catch (JsonException e) {
            throw new ApiError(400, "bad_json");
        }
    }

    private static String text(Map<String, Object> body, String key) throws ApiError {
        if (body.get(key) instanceof String s && s.length() <= MAX_FIELD) {
            return s;
        }
        throw new ApiError(400, "bad_request");
    }

    private static String optionalText(Map<String, Object> body, String key) throws ApiError {
        return body.containsKey(key) ? text(body, key) : null;
    }

    // ---- responses ----

    private Map<String, Object> view(PaymentResult r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("paymentId", r.paymentId());
        m.put("state", r.state());
        Receipt receipt = r.receipt();
        m.put("receipt", receipt == null ? null : Json.parseObject(receipt.toJson()));
        m.put("refund", payments.refundState(r.paymentId())); // crypto only: DUE or UNCONFIRMED, else null
        return m;
    }

    /** Writes a JSON response with the security headers; a client that has gone away is ignored. */
    private static void send(HttpExchange x, int status, Map<String, Object> body) {
        try {
            byte[] bytes = Json.write(body).getBytes(StandardCharsets.UTF_8);
            Headers h = x.getResponseHeaders();
            h.set("Content-Type", "application/json; charset=utf-8");
            h.set("Cache-Control", "no-store");
            h.set("X-Content-Type-Options", "nosniff");
            h.set("Strict-Transport-Security", "max-age=31536000");
            if (status >= 500 || (declaresBody(x) && BODY_READ.get() != x)) {
                // Overloaded or failed, or refused with the body unread (429, 401, 413...): the
                // connection will not be read any further, and the client is told so.
                h.set("Connection", "close");
            }
            x.sendResponseHeaders(status, bytes.length);
            try (OutputStream out = x.getResponseBody()) {
                out.write(bytes);
            }
        } catch (IOException | RuntimeException e) {
            // The client closed the connection or the response had already started.
        }
    }
}
