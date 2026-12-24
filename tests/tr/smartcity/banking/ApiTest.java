package tr.smartcity.banking;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

import tr.smartcity.banking.BankFixture.Fault;
import tr.smartcity.banking.BankFixture.Faulty;
import tr.smartcity.city.CityController;
import tr.smartcity.city.CityMain;
import tr.smartcity.common.Config;
import tr.smartcity.common.Json;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.crypto.CryptoMain;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * The public API end to end: a real HTTPS client against BankingMain, which
 * talks to an in-process city over mutual TLS and to the crypto sandbox.
 * Covers the gates in front of every request (overload, rate limit, Origin,
 * size, session), access control between users, hostile input in every
 * field, idempotent retries, and a first latency measurement.
 */
public final class ApiTest implements Suite {
    private static final String PW = "correct-horse-battery";
    private static final String INJ = "x' OR '1'='1'; DROP TABLE users; --";
    private static final CityController CITY = CityController.getInstance();

    /** A response: status, raw body, parsed body (empty map if the body is not a JSON object). */
    private record Resp(int status, String body, Map<String, Object> json, HttpResponse<String> raw) {
        String error() {
            return (String) json.get("error");
        }
    }

    private SSLContext trust;
    private String base;

    private HttpClient client(String localAddress) throws Exception {
        HttpClient.Builder b = HttpClient.newBuilder().sslContext(trust).version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5));
        if (localAddress != null) {
            b.localAddress(InetAddress.getByName(localAddress));
        }
        return b.build();
    }

    /** Sends one request; headers are name, value pairs. A null body sends none. */
    private Resp callAt(HttpClient c, String url, String method, String path, String token, String body,
            String... headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url + path)).timeout(Duration.ofSeconds(20));
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        if (body != null) {
            b.header("Content-Type", "application/json");
        }
        for (int i = 0; i < headers.length; i += 2) {
            b.header(headers[i], headers[i + 1]);
        }
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        HttpResponse<String> r = c.send(b.build(), HttpResponse.BodyHandlers.ofString());
        Map<String, Object> json;
        try {
            json = Json.parseObject(r.body());
        } catch (RuntimeException e) {
            json = Map.of();
        }
        return new Resp(r.statusCode(), r.body(), json, r);
    }

    private Resp call(HttpClient c, String method, String path, String token, String body, String... headers)
            throws Exception {
        return callAt(c, base, method, path, token, body, headers);
    }

    private String login(HttpClient c, String user) throws Exception {
        Resp r = call(c, "POST", "/api/login", null, Json.write(Map.of("user", user, "password", PW)));
        T.eq(200, r.status());
        return (String) r.json().get("token");
    }

    private static String payBody(String service, String target, long amount, String method) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("service", service);
        m.put("target", target);
        m.put("amount", amount);
        m.put("method", method);
        return Json.write(m);
    }

    private static long userId(BankingMain bank, String name) throws Exception {
        return BankFixture.num(bank.db(), "SELECT id FROM users WHERE username = ?", name);
    }

    private static void fund(BankingMain bank, String name, long balance) throws Exception {
        BankFixture.update(bank.db(), "UPDATE accounts SET balance_minor = ? WHERE user_id = ?", balance,
                userId(bank, name));
    }

    private static long account(BankingMain bank, String name, String column) throws Exception {
        String sql = column.equals("reserved") ? "SELECT reserved_minor FROM accounts WHERE user_id = ?"
                : "SELECT balance_minor FROM accounts WHERE user_id = ?";
        return BankFixture.num(bank.db(), sql, userId(bank, name));
    }

    @Override
    public void run(T t) throws Exception {
        Path run = BankFixture.run();
        Path dir = run.resolve("banking");
        trust = TlsContexts.client(null, null, dir.resolve("trust.p12"),
                Files.readString(dir.resolve("tls.pass")).trim().toCharArray());
        CityMain city = BankFixture.freshCity();
        CryptoMain sandbox = new CryptoMain(Config.of(Map.of("runDir", run.toString(), "crypto.host", "127.0.30.1",
                "crypto.port", "0", "crypto.allowedPeers", "127.0.10.1")));
        sandbox.start();
        Faulty[] net = new Faulty[1];
        BankingMain bank = BankingMain.loopback(run, city.normalPort(), Map.of("banking.crypto.enabled", "true",
                "crypto.host", "127.0.30.1", "crypto.port", Integer.toString(sandbox.port())));
        bank.transportWrapper = inner -> net[0] = new Faulty(inner);
        bank.start();
        base = "https://127.0.10.1:" + bank.port();
        HttpClient http = client(null);
        try {
            bank.auth().createUser("res001", PW, "RESIDENT", "");
            bank.auth().createUser("res002", PW, "RESIDENT", "");
            bank.auth().createUser("res003", PW, "RESIDENT", "");
            bank.auth().createUser("mer01", PW, "MERCHANT", "charger-01,charger-02");
            fund(bank, "res001", 100_000);
            fund(bank, "res002", 100_000);
            String a = login(http, "res001");
            String b = login(http, "res002");
            String m = login(http, "mer01");

            payments(t, bank, http, a, net);
            crypto(t, bank, http, a, sandbox);
            gates(t, bank, http, a);
            accessControl(t, http, a, b, m);
            injection(t, bank, a);
            latency(t, bank, http, b);
        } finally {
            bank.stop();
            sandbox.stop();
        }
        try {
            rateLimit(t, run, city.normalPort());
            unreadBodies(t, run, city.normalPort());
            overload(t, run, city.normalPort());
        } finally {
            city.stop();
            CITY.resetForTests();
        }
    }

    private void payments(T t, BankingMain bank, HttpClient http, String a, Faulty[] net) {
        t.test("api: login, pay and read back over TLS 1.3; the receipt is the city's and verifies", () -> {
            Resp bal = call(http, "GET", "/api/balance", a, null);
            T.eq(200, bal.status());
            T.eq("TLSv1.3", bal.raw().sslSession().orElseThrow().getProtocol());
            T.eq(Map.of("balance", 100_000L, "reserved", 0L, "available", 100_000L, "utilityDue", 0L), bal.json());

            Resp pay = call(http, "POST", "/api/pay", a, payBody("EV_CHARGE", "charger-01", 1_500, "FIAT"));
            T.eq(200, pay.status());
            T.eq("COMMITTED", pay.json().get("state"));
            Receipt receipt = Receipt.fromJson(Json.write(pay.json().get("receipt")));
            T.check(receipt.verify(BankFixture.receiptKey()), "receipt from the API verifies under the city key");
            T.eq("EXECUTED", receipt.status());
            T.eq(pay.json().get("paymentId"), receipt.paymentId());
            T.eq("UNLOCKED", CITY.deviceState("charger-01"));

            T.eq(98_500L, call(http, "GET", "/api/balance", a, null).json().get("balance"));
            Resp hist = call(http, "GET", "/api/history", a, null);
            List<?> rows = (List<?>) hist.json().get("payments");
            T.eq(1, rows.size());
            Map<?, ?> row = (Map<?, ?>) rows.get(0);
            T.eq(pay.json().get("paymentId"), row.get("paymentId"));
            T.eq("charger-01", row.get("target"));
            T.eq(1_500L, row.get("amount"));
            Resp one = call(http, "GET", "/api/payment?id=" + pay.json().get("paymentId"), a, null);
            T.eq(200, one.status());
            T.eq(pay.json(), one.json());
        });

        t.test("api: TLS 1.2 is not offered", () -> {
            HttpClient old = HttpClient.newBuilder().sslContext(trust).version(HttpClient.Version.HTTP_1_1)
                    .sslParameters(new SSLParameters(null, new String[] {"TLSv1.2"})).build();
            T.throwsEx(IOException.class, () -> call(old, "GET", "/api/balance", a, null));
        });

        t.test("api: every response forbids caching and sniffing and is JSON; errors are a bare code", () -> {
            for (Resp r : List.of(call(http, "GET", "/api/balance", a, null),
                    call(http, "GET", "/api/balance", null, null), call(http, "GET", "/nope", a, null))) {
                T.eq("no-store", r.raw().headers().firstValue("Cache-Control").orElse(null));
                T.eq("nosniff", r.raw().headers().firstValue("X-Content-Type-Options").orElse(null));
                T.eq("application/json; charset=utf-8", r.raw().headers().firstValue("Content-Type").orElse(null));
                T.check(r.raw().headers().firstValue("Set-Cookie").isEmpty(), "no cookies");
            }
            T.eq(Map.of("error", "unauthorized"), call(http, "GET", "/api/balance", null, null).json());
            // An unexpected failure inside a handler shows nothing of itself.
            bank.handlers().beforeRoute = () -> {
                throw new IllegalStateException("SELECT secret FROM users at Db.java:42");
            };
            try {
                Resp r = call(http, "GET", "/api/balance", a, null);
                T.eq(500, r.status());
                T.eq("{\"error\":\"internal\"}", r.body());
            } finally {
                bank.handlers().beforeRoute = () -> { };
            }
        });

        t.test("api: insufficient funds is 402; a city rejection is 409 with the signed rejection", () -> {
            Resp poor = call(http, "POST", "/api/pay", a, payBody("EV_CHARGE", "charger-02", 1_000_000, "FIAT"));
            T.eq(402, poor.status());
            T.eq("insufficient_funds", poor.error());
            Resp rejected = call(http, "POST", "/api/pay", a, payBody("EV_CHARGE", "charger-77", 100, "FIAT"));
            T.eq(409, rejected.status());
            T.eq("RELEASED", rejected.json().get("state"));
            T.eq("rejected_by_city", rejected.error());
            T.eq("BAD_INPUT", ((Map<?, ?>) rejected.json().get("receipt")).get("reason"));
            T.eq(98_500L, account(bank, "res001", "balance"));
            T.eq(0L, account(bank, "res001", "reserved"));
        });

        t.test("api: a lost city reply gives 202 PENDING_RECONCILE; the client polls until COMMITTED", () -> {
            net[0].failNext(Fault.DROP_RESPONSE);
            Resp pay = call(http, "POST", "/api/pay", a, payBody("TRANSIT_PASS", "gate-01", 400, "FIAT"));
            T.eq(202, pay.status());
            T.eq("PENDING_RECONCILE", pay.json().get("state"));
            T.eq(null, pay.json().get("receipt"));
            String path = "/api/payment?id=" + pay.json().get("paymentId");
            T.eq("PENDING_RECONCILE", call(http, "GET", path, a, null).json().get("state"));
            Resp bal = call(http, "GET", "/api/balance", a, null);
            T.eq(400L, bal.json().get("reserved"));
            T.eq(98_100L, bal.json().get("available"));
            // The scheduled reconciler is off in this set-up; one pass by hand. It is due 5 s after the send.
            BankFixture.update(bank.db(), "UPDATE payments SET next_attempt_ts = 0 WHERE id = ?",
                    pay.json().get("paymentId"));
            T.eq(1, bank.reconciler().runOnce());
            Resp done = call(http, "GET", path, a, null);
            T.eq("COMMITTED", done.json().get("state"));
            T.eq("EXECUTED", ((Map<?, ?>) done.json().get("receipt")).get("status"));
            T.eq(1L, CITY.actuations("gate-01"));
            T.eq(98_100L, account(bank, "res001", "balance"));
        });

        t.test("api: a retry with the same Idempotency-Key returns the same payment and charges once", () -> {
            String body = payBody("EV_CHARGE", "charger-03", 700, "FIAT");
            Resp first = call(http, "POST", "/api/pay", a, body, "Idempotency-Key", "retry-0001");
            Resp again = call(http, "POST", "/api/pay", a, body, "Idempotency-Key", "retry-0001");
            T.eq(200, first.status());
            T.eq(200, again.status());
            T.eq(first.json(), again.json());
            T.eq(1L, CITY.actuations("charger-03"));
            T.eq(97_400L, account(bank, "res001", "balance"));
            Resp changed = call(http, "POST", "/api/pay", a, payBody("EV_CHARGE", "charger-03", 701, "FIAT"),
                    "Idempotency-Key", "retry-0001");
            T.eq(409, changed.status());
            T.eq("idempotency_key_reused", changed.error());
            T.eq(400, call(http, "POST", "/api/pay", a, body, "Idempotency-Key", "bad key!").status());
            T.eq(97_400L, account(bank, "res001", "balance"));
        });
    }

    private void crypto(T t, BankingMain bank, HttpClient http, String a, CryptoMain sandbox) {
        t.test("api: a crypto payment settles through the sandbox; with the sandbox gone it is 502, nothing "
                + "is reserved and a concurrent fiat payment succeeds", () -> {
            long before = account(bank, "res001", "balance");
            Map<String, Object> body = new HashMap<>(Json.parseObject(payBody("EV_CHARGE", "charger-04", 900,
                    "CRYPTO")));
            body.put("asset", "BTC");
            T.eq(400, call(http, "POST", "/api/pay", a, Json.write(body)).status()); // no transfer reference
            body.put("txRef", "apitx00001");
            Resp ok = call(http, "POST", "/api/pay", a, Json.write(body));
            T.eq(200, ok.status());
            T.eq(null, ok.json().get("refund"));
            Resp reused = call(http, "POST", "/api/pay", a, Json.write(body));
            T.eq(409, reused.status());
            T.eq("{\"error\":\"tx_ref_reused\"}", reused.body());
            T.eq(1L, CITY.actuations("charger-04"));
            // Settled, then refused by the city: no fiat appears and the refund is shown as due.
            body.put("txRef", "apitx00002");
            body.put("target", "charger-77");
            Resp released = call(http, "POST", "/api/pay", a, Json.write(body));
            T.eq(409, released.status());
            T.eq("DUE", released.json().get("refund"));
            T.eq("DUE", call(http, "GET", "/api/payment?id=" + released.json().get("paymentId"), a, null).json()
                    .get("refund"));
            T.eq(before, account(bank, "res001", "balance"));
            T.eq(0L, account(bank, "res001", "reserved"));
            T.eq("UNLOCKED", CITY.deviceState("charger-04"));
            T.eq(before, account(bank, "res001", "balance")); // paid in crypto

            sandbox.stop();
            long rows = BankFixture.num(bank.db(), "SELECT COUNT(*) FROM payments");
            HttpClient second = client(null);
            CompletableFuture<Resp> fiat = CompletableFuture.supplyAsync(() -> {
                try {
                    return call(second, "POST", "/api/pay", a, payBody("EV_CHARGE", "charger-05", 100, "FIAT"));
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            body.put("txRef", "apitx00003");
            body.put("target", "charger-06");
            Resp failed = call(http, "POST", "/api/pay", a, Json.write(body));
            T.eq(502, failed.status());
            T.eq("{\"error\":\"crypto_unavailable\"}", failed.body());
            T.eq(200, fiat.get(10, TimeUnit.SECONDS).status());
            T.eq(rows + 1, BankFixture.num(bank.db(), "SELECT COUNT(*) FROM payments")); // only the fiat one
            T.eq(before - 100, account(bank, "res001", "balance"));
            T.eq(0L, account(bank, "res001", "reserved"));
            T.eq("LOCKED", CITY.deviceState("charger-06"));
            T.eq("UNLOCKED", CITY.deviceState("charger-05"));
        });
    }

    private void gates(T t, BankingMain bank, HttpClient http, String a) {
        t.test("api: a missing, malformed, misplaced or ended session is 401", () -> {
            String pay = payBody("EV_CHARGE", "charger-07", 100, "FIAT");
            T.eq(401, call(http, "GET", "/api/balance", null, null).status());
            T.eq(401, call(http, "POST", "/api/pay", null, pay).status());
            T.eq(401, call(http, "GET", "/api/balance", "short", null).status());
            T.eq(401, call(http, "GET", "/api/balance", "A".repeat(43), null).status()); // well formed, unknown
            T.eq(401, call(http, "GET", "/api/balance", a + "x", null).status());
            T.eq(401, call(http, "GET", "/api/balance", null, null, "Authorization", a).status()); // no scheme
            T.eq(401, call(http, "GET", "/api/balance", null, null, "Authorization", "Basic " + a).status());
            // The token is honoured in the Authorization header only: not as a cookie, not in the URL.
            T.eq(401, call(http, "GET", "/api/balance", null, null, "Cookie", "token=" + a).status());
            T.eq(401, call(http, "GET", "/api/balance?token=" + a, null, null).status());
            T.eq(401, call(http, "POST", "/api/login", null,
                    Json.write(Map.of("user", "res001", "password", "wrong-password"))).status());
            T.eq("LOCKED", CITY.deviceState("charger-07"));

            String temp = login(http, "res002");
            T.eq(200, call(http, "GET", "/api/balance", temp, null).status());
            T.eq(200, call(http, "POST", "/api/logout", temp, null).status());
            T.eq(401, call(http, "GET", "/api/balance", temp, null).status());
        });

        t.test("api: a foreign Origin is 403 before anything else happens; an allowed one passes", () -> {
            String pay = payBody("EV_CHARGE", "charger-07", 100, "FIAT");
            Resp evil = call(http, "POST", "/api/pay", a, pay, "Origin", "https://evil.example");
            T.eq(403, evil.status());
            T.eq("forbidden_origin", evil.error());
            T.eq(403, call(http, "GET", "/api/balance", a, null, "Origin", "null").status());
            T.eq(403, call(http, "GET", "/api/balance", a, null, "Origin", "http://127.0.10.1:8443").status());
            T.eq("LOCKED", CITY.deviceState("charger-07"));
            T.eq(200, call(http, "GET", "/api/balance", a, null, "Origin", "https://127.0.10.1:8443").status());
        });

        t.test("api: a 5000-byte body is 413; malformed requests are 400, 404, 405 or 415", () -> {
            long rows = BankFixture.num(bank.db(), "SELECT COUNT(*) FROM payments");
            String head = "{\"service\":\"EV_CHARGE\",\"pad\":\"";
            String big = head + "x".repeat(5000 - head.length() - 2) + "\"}";
            T.eq(5000, big.length());
            Resp r = call(http, "POST", "/api/pay", a, big);
            T.eq(413, r.status());
            T.eq("body_too_large", r.error());
            T.eq(413, call(http, "POST", "/api/login", null, big).status());
            String exact = payBody("EV_CHARGE", "charger-07", 100, "FIAT");
            T.eq(400, call(http, "POST", "/api/pay", a, exact + " ".repeat(4095 - exact.length()) + "x").status()); // 4096 bytes: read, then not JSON

            for (String bad : List.of("", "not json", "[1,2]", "{\"service\":\"EV_CHARGE\"}",
                    "{\"service\":\"EV_CHARGE\",\"target\":\"charger-07\",\"amount\":\"100\",\"method\":\"FIAT\"}",
                    "{\"service\":\"EV_CHARGE\",\"target\":\"charger-07\",\"amount\":1.5,\"method\":\"FIAT\"}",
                    "{\"service\":\"EV_CHARGE\",\"target\":\"charger-07\",\"amount\":100,\"method\":\"FIAT\","
                            + "\"userId\":1}",
                    "{\"service\":7,\"target\":\"charger-07\",\"amount\":100,\"method\":\"FIAT\"}",
                    "{\"service\":\"EV_CHARGE\",\"target\":\"charger-07\",\"amount\":99999999999999999999,"
                            + "\"method\":\"FIAT\"}",
                    "[".repeat(50))) {
                T.eq(400, call(http, "POST", "/api/pay", a, bad).status());
            }
            T.eq(400, call(http, "POST", "/api/login", null, "{\"user\":\"res001\"}").status());
            T.eq(400, call(http, "POST", "/api/login", null,
                    "{\"user\":\"res001\",\"password\":\"x\",\"admin\":true}").status());
            T.eq(400, call(http, "GET", "/api/payment", a, null).status());
            T.eq(400, call(http, "GET", "/api/payment?id=1", a, null).status());
            T.eq(404, call(http, "GET", "/api/payment?id=" + "0".repeat(32), a, null).status());
            T.eq(404, call(http, "GET", "/api/users", a, null).status());
            T.eq(404, call(http, "GET", "/", a, null).status());
            T.eq(405, call(http, "GET", "/api/pay", a, null).status());
            T.eq(405, call(http, "POST", "/api/balance", a, "{}").status());
            T.eq(405, call(http, "DELETE", "/api/history", a, null).status());
            T.eq(415, call(http, "POST", "/api/pay", a, null, "Content-Type", "text/plain").status());
            T.eq(rows, BankFixture.num(bank.db(), "SELECT COUNT(*) FROM payments"));
            T.eq("LOCKED", CITY.deviceState("charger-07"));
        });
    }

    private void accessControl(T t, HttpClient http, String a, String b, String m) {
        t.test("api: resident A cannot read resident B's history or payments", () -> {
            Resp pb = call(http, "POST", "/api/pay", b, payBody("EV_CHARGE", "charger-02", 250, "FIAT"));
            T.eq(200, pb.status());
            String idB = (String) pb.json().get("paymentId");
            List<?> histA = (List<?>) call(http, "GET", "/api/history", a, null).json().get("payments");
            T.check(histA.stream().noneMatch(r -> idB.equals(((Map<?, ?>) r).get("paymentId"))),
                    "B's payment is not in A's history");
            T.check(!histA.isEmpty(), "A still sees its own");
            Resp probe = call(http, "GET", "/api/payment?id=" + idB, a, null);
            T.eq(404, probe.status()); // indistinguishable from an id that does not exist
            T.eq("{\"error\":\"not_found\"}", probe.body());
            T.eq(200, call(http, "GET", "/api/payment?id=" + idB, b, null).status());
            T.eq(99_750L, call(http, "GET", "/api/balance", b, null).json().get("balance"));
        });

        t.test("api: a merchant sees only payments on its own targets and cannot pay", () -> {
            Resp other = call(http, "POST", "/api/pay", b, payBody("EV_CHARGE", "charger-08", 300, "FIAT"));
            String outside = (String) other.json().get("paymentId");
            List<?> rows = (List<?>) call(http, "GET", "/api/history", m, null).json().get("payments");
            T.check(rows.size() >= 2, "the merchant sees payments of several residents");
            for (Object row : rows) {
                String target = (String) ((Map<?, ?>) row).get("target");
                T.check(target.equals("charger-01") || target.equals("charger-02"), "foreign target " + target);
                T.check(!((Map<?, ?>) row).containsKey("userId"), "no payer identity is exposed");
            }
            T.eq(404, call(http, "GET", "/api/payment?id=" + outside, m, null).status());
            T.eq(403, call(http, "POST", "/api/pay", m, payBody("EV_CHARGE", "charger-01", 100, "FIAT")).status());
        });
    }

    private void injection(T t, BankingMain bank, String a) {
        t.test("api: SQL injection strings in every field are refused and change nothing", () -> {
            // From its own source address: the failed logins must not lock out the other tests.
            HttpClient http = client("127.0.0.66");
            long users = BankFixture.num(bank.db(), "SELECT COUNT(*) FROM users");
            long rows = BankFixture.num(bank.db(), "SELECT COUNT(*) FROM payments");
            long sessions = BankFixture.num(bank.db(), "SELECT COUNT(*) FROM sessions");
            List<Resp> all = new ArrayList<>();
            for (String inj : List.of(INJ, "' OR 1=1 --", "res001'--", "\"; DELETE FROM accounts; --",
                    "1; SHUTDOWN", "' UNION SELECT pw_hash FROM users --")) {
                String q = Json.write(inj);
                all.add(call(http, "POST", "/api/login", null, "{\"user\":" + q + ",\"password\":\"" + PW + "\"}"));
                all.add(call(http, "POST", "/api/login", null, "{\"user\":\"res003\",\"password\":" + q + "}"));
                for (String field : List.of("service", "target", "method", "asset", "txRef")) {
                    Map<String, Object> body = new HashMap<>(Json.parseObject(
                            payBody("EV_CHARGE", "charger-09", 100, field.equals("asset") || field.equals("txRef")
                                    ? "CRYPTO" : "FIAT")));
                    body.put(field, inj);
                    all.add(call(http, "POST", "/api/pay", a, Json.write(body)));
                }
                all.add(call(http, "POST", "/api/pay", a, "{\"service\":\"EV_CHARGE\",\"target\":\"charger-09\","
                        + "\"amount\":" + q + ",\"method\":\"FIAT\"}"));
                all.add(call(http, "GET", "/api/payment?id=" + java.net.URLEncoder.encode(inj,
                        java.nio.charset.StandardCharsets.UTF_8), a, null));
                all.add(call(http, "GET", "/api/balance", java.net.URLEncoder.encode(inj,
                        java.nio.charset.StandardCharsets.UTF_8), null));
            }
            all.add(call(http, "POST", "/api/pay", a, payBody("EV_CHARGE", "charger-09", 100, "FIAT"),
                    "Idempotency-Key", "k' OR '1'='1"));
            for (Resp r : all) {
                T.check(r.status() == 400 || r.status() == 401, "status " + r.status() + " body " + r.body());
                T.check(r.json().keySet().equals(java.util.Set.of("error")), "bare error code: " + r.body());
                String lower = r.body().toLowerCase(java.util.Locale.ROOT);
                for (String leak : List.of("sql", "select", "exception", "h2", "syntax", "jdbc", "tr.smartcity")) {
                    T.check(!lower.contains(leak), "response leaks '" + leak + "': " + r.body());
                }
            }
            T.eq(users, BankFixture.num(bank.db(), "SELECT COUNT(*) FROM users"));
            T.eq(rows, BankFixture.num(bank.db(), "SELECT COUNT(*) FROM payments"));
            T.eq(sessions, BankFixture.num(bank.db(), "SELECT COUNT(*) FROM sessions"));
            T.eq("LOCKED", CITY.deviceState("charger-09"));
            T.eq(0L, account(bank, "res001", "reserved"));
        });
    }

    private void latency(T t, BankingMain bank, HttpClient http, String b) {
        t.test("api: first end-to-end latency, 200 sequential fiat EV payments over HTTPS (printed)", () -> {
            long before = account(bank, "res002", "balance");
            long[] micros = new long[200];
            String[] bodies = new String[20];
            for (int i = 0; i < 20; i++) {
                bodies[i] = payBody("EV_CHARGE", String.format("charger-%02d", i + 1), 10, "FIAT");
            }
            for (int i = 0; i < 20; i++) { // warm-up, not measured
                T.eq(200, call(http, "POST", "/api/pay", b, bodies[i]).status());
            }
            for (int i = 0; i < micros.length; i++) {
                long start = System.nanoTime();
                Resp r = call(http, "POST", "/api/pay", b, bodies[i % 20]);
                micros[i] = (System.nanoTime() - start) / 1000;
                T.eq(200, r.status());
            }
            Arrays.sort(micros);
            System.out.printf("INFO  latency of POST /api/pay (fiat EV, n=200, sequential, kept-alive): "
                    + "median %.2f ms, p95 %.2f ms, max %.2f ms%n", micros[99] / 1000.0, micros[189] / 1000.0,
                    micros[199] / 1000.0);
            T.eq(before - 2_200, account(bank, "res002", "balance"));
            T.check(micros[189] < 250_000, "p95 is inside the 250 ms budget");
        });
    }

    private void rateLimit(T t, Path run, int cityPort) {
        t.test("api: the 41st immediate request from one address is 429 while another address is served", () -> {
            BankingMain limited = BankingMain.loopback(run, cityPort, Map.of("defence.rateLimit", "true",
                    "ratelimit.perIp.rate", "0.2", "ratelimit.perIp.burst", "40", "ratelimit.global.rate", "400",
                    "ratelimit.maxTracked", "100"));
            limited.start();
            try {
                String url = "https://127.0.10.1:" + limited.port();
                HttpClient flood = client("127.0.0.2");
                HttpClient other = client("127.0.0.3");
                for (int i = 1; i <= 40; i++) {
                    T.eq(401, callAt(flood, url, "GET", "/api/balance", null, null).status()); // served (no session)
                }
                Resp r = callAt(flood, url, "GET", "/api/balance", null, null);
                T.eq(429, r.status());
                T.eq("{\"error\":\"rate_limited\"}", r.body());
                T.eq("1", r.raw().headers().firstValue("Retry-After").orElse(null));
                T.eq(429, callAt(flood, url, "POST", "/api/login", null,
                        Json.write(Map.of("user", "res001", "password", PW))).status());
                T.eq(401, callAt(other, url, "GET", "/api/balance", null, null).status());
            } finally {
                limited.stop();
            }
        });
    }

    /** Opens a TLS connection from the given address and sends the head of a POST whose body never follows. */
    private javax.net.ssl.SSLSocket bodilessPost(String from, int port) throws Exception {
        java.net.Socket raw = new java.net.Socket();
        raw.bind(new java.net.InetSocketAddress(InetAddress.getByName(from), 0));
        raw.connect(new java.net.InetSocketAddress(InetAddress.getByName("127.0.10.1"), port), 5000);
        raw.setSoTimeout(8000);
        javax.net.ssl.SSLSocket s = (javax.net.ssl.SSLSocket) trust.getSocketFactory()
                .createSocket(raw, "127.0.10.1", port, true);
        s.getOutputStream().write(("POST /api/login HTTP/1.1\r\nHost: 127.0.10.1\r\n"
                + "Content-Type: application/json\r\nContent-Length: 4000\r\n\r\n")
                .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        s.getOutputStream().flush();
        return s;
    }

    private void unreadBodies(T t, Path run, int cityPort) {
        t.test("api: rate-limited POSTs whose body never arrives are closed unread and cannot hold the intake "
                + "threads", () -> {
            BankingMain limited = BankingMain.loopback(run, cityPort, Map.of("defence.rateLimit", "true",
                    "ratelimit.perIp.rate", "0.2", "ratelimit.perIp.burst", "1", "ratelimit.global.rate", "400",
                    "ratelimit.maxTracked", "100", "banking.intake", "2"));
            limited.start();
            List<javax.net.ssl.SSLSocket> stalled = new ArrayList<>();
            try {
                String url = "https://127.0.10.1:" + limited.port();
                T.eq(401, callAt(client("127.0.0.2"), url, "GET", "/api/balance", null, null).status()); // burst used
                for (int i = 0; i < 6; i++) { // three times the intake threads
                    stalled.add(bodilessPost("127.0.0.2", limited.port()));
                }
                Thread.sleep(300);
                long start = System.nanoTime();
                T.eq(401, callAt(client("127.0.0.3"), url, "GET", "/api/balance", null, null).status());
                long ms = (System.nanoTime() - start) / 1_000_000;
                T.check(ms < 1500, "another address is served at once, not after the stalled bodies time out: " + ms);
                for (javax.net.ssl.SSLSocket s : stalled) {
                    String answer = new String(s.getInputStream().readAllBytes(),
                            java.nio.charset.StandardCharsets.ISO_8859_1); // returns because the server hangs up
                    T.check(answer.startsWith("HTTP/1.1 429"), answer);
                    T.check(answer.toLowerCase(java.util.Locale.ROOT).contains("connection: close"), answer);
                }
            } finally {
                for (javax.net.ssl.SSLSocket s : stalled) {
                    s.close();
                }
                limited.stop();
            }
        });
    }

    private void overload(T t, Path run, int cityPort) {
        t.test("api: with every worker busy and the queue full, the next request gets 503 at once", () -> {
            BankingMain small = BankingMain.loopback(run, cityPort, Map.of("banking.workers", "1",
                    "banking.queue", "1"));
            small.start();
            CountDownLatch entered = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            try {
                String url = "https://127.0.10.1:" + small.port();
                small.handlers().beforeRoute = () -> {
                    entered.countDown();
                    try {
                        release.await(20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                };
                List<CompletableFuture<Integer>> held = new ArrayList<>();
                for (int i = 0; i < 2; i++) { // the first occupies the worker, the second the queue
                    HttpClient c = client(null);
                    held.add(CompletableFuture.supplyAsync(() -> {
                        try {
                            return callAt(c, url, "GET", "/api/balance", null, null).status();
                        } catch (Exception e) {
                            throw new IllegalStateException(e);
                        }
                    }));
                    if (i == 0) {
                        T.check(entered.await(10, TimeUnit.SECONDS), "first request reached the worker");
                    } else {
                        Thread.sleep(300);
                    }
                }
                long start = System.nanoTime();
                Resp shed = callAt(client(null), url, "GET", "/api/balance", null, null);
                long ms = (System.nanoTime() - start) / 1_000_000;
                T.eq(503, shed.status());
                T.eq("{\"error\":\"overloaded\"}", shed.body());
                T.check(ms < 2_000, "answered at once, not after waiting for a worker: " + ms + " ms");
                T.check(!held.get(0).isDone() && !held.get(1).isDone(), "the accepted requests are still waiting");
                release.countDown();
                T.eq(401, held.get(0).get(10, TimeUnit.SECONDS));
                T.eq(401, held.get(1).get(10, TimeUnit.SECONDS));
            } finally {
                release.countDown();
                small.stop();
            }
        });
    }
}
