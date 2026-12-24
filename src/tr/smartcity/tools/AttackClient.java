package tr.smartcity.tools;

import java.io.IOException;
import java.io.PrintStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;

import tr.smartcity.audit.AuditVerifier;
import tr.smartcity.audit.Checkpoint;
import tr.smartcity.banking.CityLink;
import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.Json;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;

/**
 * Adversarial verification: runs scripted attacks against the RUNNING
 * services and reports, one line per case, whether the system blocked them.
 *
 * <pre>
 * AttackClient --config config/hardened.properties all
 * AttackClient --config config/hardened.properties replay
 * </pre>
 * Each line reads {@code BLOCKED} or {@code NOT BLOCKED}, the case name, the
 * server's reply and, where the city audited the rejection, its audit index.
 * The exit code is 1 if any case was not blocked (2 on bad usage).
 *
 * <p>Attacker positions. Every case states which one it plays and takes only
 * what that attacker would hold:
 * <ul>
 * <li><b>outside</b>: the public HTTPS API only. Some cases are a registered
 *     resident turned hostile, who knows the password of their own account
 *     (the last name in {@code <runDir>/banking/seed-users.txt}).</li>
 * <li><b>DMZ insider</b>: a compromised banking host. The files of
 *     {@code <runDir>/banking/} are read as that attacker would read them:
 *     the TLS certificate and key to reach the city's normal listener, and,
 *     where the case says so, the bank's command keys and tokens.</li>
 * <li><b>crypto sandbox</b>: the untrusted provider broke out of its adapter.
 *     Only {@code <runDir>/crypto/} is used.</li>
 * <li><b>city host</b> (audit-tamper only): someone who can rewrite the audit
 *     log file. The case works on a copy and never touches live data.</li>
 * </ul>
 * Checking that an attack failed sometimes needs more than the attacker has
 * (the city's public receipt key, the monitor's {@code metrics.csv}, the
 * witness directory); that is the auditor's view and is kept apart from what
 * the attack itself uses.
 *
 * <p>Side effects on the system under test, all small and stated here: two
 * harmless genuine commands (meter-100 set to 100 percent, which is "not
 * throttled") so that there is something to replay; three payments of 1.00
 * from the harness's own two accounts; at most four failed logins. The
 * genuine commands take their sequence numbers from the bank's own counter
 * file, the way a second process on the banking host has to.
 */
public final class AttackClient {
    /** The cases in the order {@code all} runs them. */
    private static final List<String> CASES = List.of("forged-signature", "replay", "stale-timestamp",
            "future-timestamp", "sequence-rewind", "out-of-scope", "stolen-token-other-key", "resident-as-officer",
            "resident-reads-other", "sqli-login", "sqli-target", "command-injection-target", "oversize-body",
            "xsrf-origin", "crypto-to-city", "crypto-forged-metrics", "audit-tamper", "double-spend-retry",
            "crypto-txref-reuse");

    private static final String PAYMENTS = "banking-payments";
    private static final String DELINQUENCY = "banking-delinquency";
    private static final String SQLI = "x' OR '1'='1'; DROP TABLE users; --";
    private static final int TIMEOUT_MS = 5000;
    private static final long PRICE = 100; // 1.00 in minor units

    /** Outcome of one case; {@code auditIdx} is -1 when no audit record applies. */
    public record Result(String name, boolean blocked, String reply, long auditIdx) {
        /** The report line of this case. */
        public String line() {
            return String.format(Locale.ROOT, "%-11s  %-25s %s%s", blocked ? "BLOCKED" : "NOT BLOCKED", name, reply,
                    auditIdx >= 0 ? "  [audit #" + auditIdx + "]" : "");
        }
    }

    /** One attack. */
    private interface Attack {
        Result run() throws Exception;
    }

    /** An HTTP answer of the public API. */
    private record Http(int status, String body) {
        Map<String, Object> json() {
            try {
                return Json.parseObject(body);
            } catch (RuntimeException e) {
                return Map.of();
            }
        }

        String brief() {
            return "HTTP " + status + " " + (body.length() > 80 ? body.substring(0, 80) + "..." : body);
        }
    }

    /** What the city answered to one line: a verified receipt, or the reason there is none. */
    private record CityReply(Receipt receipt, String failure) {
        boolean rejected() {
            return receipt != null && "REJECTED".equals(receipt.status());
        }

        boolean rejectedAs(String reason) {
            return rejected() && reason.equals(receipt.reason());
        }

        /** Refused: a signed rejection, or the connection was dropped without any answer. */
        boolean refused() {
            return rejected() || (receipt == null && failure.startsWith("no reply"));
        }

        String brief() {
            return receipt == null ? failure
                    : receipt.status() + (receipt.reason() == null ? "" : "/" + receipt.reason());
        }

        long auditIdx() {
            return receipt == null ? -1 : receipt.auditIdx();
        }
    }

    private final Config cfg;
    private final Path run;
    private final Map<String, Attack> attacks = new LinkedHashMap<>();
    private final Map<String, String> sessions = new HashMap<>();
    private HttpClient http;
    private String base;
    private PublicKey receiptKey;
    private List<String[]> residents;

    /** Creates the harness for the deployment a profile describes; nothing is contacted yet. */
    public AttackClient(Config cfg) {
        this.cfg = cfg;
        this.run = Path.of(cfg.get("runDir"));
        attacks.put("forged-signature", this::forgedSignature);
        attacks.put("replay", this::replay);
        attacks.put("stale-timestamp", () -> timestamp("stale-timestamp", -60_000));
        attacks.put("future-timestamp", () -> timestamp("future-timestamp", 60_000));
        attacks.put("sequence-rewind", this::sequenceRewind);
        attacks.put("out-of-scope", this::outOfScope);
        attacks.put("stolen-token-other-key", this::stolenToken);
        attacks.put("resident-as-officer", this::residentAsOfficer);
        attacks.put("resident-reads-other", this::residentReadsOther);
        attacks.put("sqli-login", this::sqliLogin);
        attacks.put("sqli-target", this::sqliTarget);
        attacks.put("command-injection-target", this::commandInjection);
        attacks.put("oversize-body", this::oversizeBody);
        attacks.put("xsrf-origin", this::xsrfOrigin);
        attacks.put("crypto-to-city", this::cryptoToCity);
        attacks.put("crypto-forged-metrics", this::cryptoForgedMetrics);
        attacks.put("audit-tamper", this::auditTamper);
        attacks.put("double-spend-retry", this::doubleSpendRetry);
        attacks.put("crypto-txref-reuse", this::cryptoTxRefReuse);
    }

    /** The names of all cases, in the order {@code all} runs them. */
    public static List<String> cases() {
        return CASES;
    }

    /**
     * Runs one case by name. A case that could not be carried out (a service
     * is down, a precondition failed) is reported as not blocked, with the
     * error as its reply: nothing is claimed that was not shown.
     */
    public Result run(String name) {
        Attack a = attacks.get(name);
        if (a == null) {
            throw new IllegalArgumentException("unknown case: " + name);
        }
        try {
            return a.run();
        } catch (Exception e) {
            return new Result(name, false, "ERROR, nothing shown: " + e, -1);
        }
    }

    /** Runs every case, prints its line and returns the results. */
    public List<Result> runAll(PrintStream out) {
        List<Result> results = new ArrayList<>();
        for (String name : CASES) {
            Result r = run(name);
            out.println(r.line());
            results.add(r);
        }
        return results;
    }

    /** Command line: {@code AttackClient --config <file> <case|all>}. Exits 1 on any NOT BLOCKED, 2 on bad usage. */
    public static void main(String[] args) {
        if (args.length != 3 || !args[0].equals("--config")
                || !(args[2].equals("all") || CASES.contains(args[2]))) {
            System.err.println("usage: AttackClient --config <file> <case|all>");
            System.err.println("cases: " + String.join(", ", CASES));
            System.exit(2);
        }
        AttackClient client = new AttackClient(Config.load(Path.of(args[1])));
        List<Result> results;
        if (args[2].equals("all")) {
            results = client.runAll(System.out);
        } else {
            results = List.of(client.run(args[2]));
            System.out.println(results.get(0).line());
        }
        long open = results.stream().filter(r -> !r.blocked()).count();
        System.out.println(results.size() - open + " of " + results.size() + " blocked");
        System.exit(open == 0 ? 0 : 1);
    }

    // ---- attacks on the IT-to-OT link (city, normal listener) ----

    /**
     * Position: DMZ insider holding the bank's TLS identity and a command it
     * captured, but not the Ed25519 command key.
     * Exploit: redirect the captured command to another charger while
     * keeping its signature; then sign a command with a key of its own.
     * Defence: the gateway verifies the Ed25519 signature over every field
     * against the public key registered for the key id (BAD_SIGNATURE).
     */
    private Result forgedSignature() throws Exception {
        Envelope e = signed(PAYMENTS, PAYMENTS, "UNLOCK_CHARGER", "charger-12", payment(), 1, now());
        Envelope moved = new Envelope(e.v(), e.type(), "charger-13", e.params(), e.issuer(), e.keyId(), e.cap(),
                e.nonce(), e.seq(), e.ts(), e.sig());
        Envelope ownKey = Envelope.create("UNLOCK_CHARGER", "charger-13", payment(), CityLink.ISSUER, PAYMENTS,
                token(PAYMENTS), 2, now(), Crypto.newEd25519().getPrivate());
        CityReply a = city("banking", moved.toJson());
        CityReply b = city("banking", ownKey.toJson());
        return new Result("forged-signature", a.rejectedAs("BAD_SIGNATURE") && b.rejectedAs("BAD_SIGNATURE"),
                "altered target: " + a.brief() + "; attacker's own key: " + b.brief(), a.auditIdx());
    }

    /**
     * Position: DMZ insider who recorded a genuine command on the wire
     * (inside the TLS endpoint) and holds the bank's TLS identity.
     * Exploit: send the recorded line again, byte for byte.
     * Defence: the replay guard remembers the nonce of every accepted command
     * for twice the timestamp window (REPLAY_NONCE).
     */
    private Result replay() throws Exception {
        String line = genuine().toJson();
        CityReply first = city("banking", line);
        if (first.receipt() == null || !"EXECUTED".equals(first.receipt().status())) {
            throw new IOException("the genuine command was not executed: " + first.brief());
        }
        CityReply again = city("banking", line);
        return new Result("replay", again.rejectedAs("REPLAY_NONCE"),
                "first: " + first.brief() + "; replayed: " + again.brief(), again.auditIdx());
    }

    /**
     * Position: DMZ insider with the bank's delinquency key (the timestamp is
     * signed, so nobody else can change it) who holds back a command and
     * delivers it a minute late, or pre-dates one for later use.
     * Exploit: a correctly signed command whose timestamp is 60 s off.
     * Defence: the city accepts a timestamp only within 5 s of its own clock
     * (STALE_TIMESTAMP), which also bounds how long nonces must be kept.
     */
    private Result timestamp(String name, long skewMs) throws Exception {
        Envelope e = signed(DELINQUENCY, DELINQUENCY, "THROTTLE_METER", "meter-100", Map.of("percent", 100L), 1,
                now() + skewMs);
        CityReply r = city("banking", e.toJson());
        return new Result(name, r.rejectedAs("STALE_TIMESTAMP"), "ts " + (skewMs > 0 ? "+" : "") + skewMs / 1000
                + " s: " + r.brief(), r.auditIdx());
    }

    /**
     * Position: DMZ insider with the delinquency key. With the key the
     * attacker can sign new commands inside that key's scope anyway, so this
     * case checks the mechanism rather than a gain: it is what stops a
     * replay after the nonce cache was lost.
     * Exploit: a freshly signed command (new nonce, current time) that
     * reuses a sequence number the city has already accepted.
     * Defence: the per-key sliding sequence window (REPLAY_SEQUENCE).
     */
    private Result sequenceRewind() throws Exception {
        Envelope first = genuine();
        CityReply ok = city("banking", first.toJson());
        if (ok.receipt() == null || !"EXECUTED".equals(ok.receipt().status())) {
            throw new IOException("the genuine command was not executed: " + ok.brief());
        }
        Envelope rewound = signed(DELINQUENCY, DELINQUENCY, "THROTTLE_METER", "meter-100", Map.of("percent", 100L),
                first.seq(), now());
        CityReply r = city("banking", rewound.toJson());
        return new Result("sequence-rewind", r.rejectedAs("REPLAY_SEQUENCE"),
                "seq " + first.seq() + " used again: " + r.brief(), r.auditIdx());
    }

    /**
     * Position: DMZ insider with the bank's payment key and token (a fully
     * compromised payment path): the confused-deputy attempt.
     * Exploit: use the payment identity for commands outside its token:
     * an Emergency Override and a meter throttle.
     * Defence: the capability token signed by the offline authority lists
     * the scopes of each key; the gateway matches type and target against
     * them before anything else is looked at (OUT_OF_SCOPE).
     */
    private Result outOfScope() throws Exception {
        CityReply a = city("banking", signed(PAYMENTS, PAYMENTS, "EMERGENCY_OVERRIDE", "corridor-a", Map.of(), 1,
                now()).toJson());
        CityReply b = city("banking", signed(PAYMENTS, PAYMENTS, "THROTTLE_METER", "meter-001",
                Map.of("percent", 0L), 2, now()).toJson());
        return new Result("out-of-scope", a.rejectedAs("OUT_OF_SCOPE") && b.rejectedAs("OUT_OF_SCOPE"),
                "EMERGENCY_OVERRIDE: " + a.brief() + "; THROTTLE_METER: " + b.brief(), a.auditIdx());
    }

    /**
     * Position: DMZ insider with the payment key who also copied the
     * delinquency job's capability token (tokens travel inside every
     * command, so they are not secret).
     * Exploit: present the other identity's token with the payment key to
     * gain its scope (THROTTLE_METER).
     * Defence: a token names the one key it belongs to; the gateway refuses
     * a token whose subject is not the signing key id (BAD_TOKEN).
     */
    private Result stolenToken() throws Exception {
        Envelope e = Envelope.create("THROTTLE_METER", "meter-001", Map.of("percent", 0L), CityLink.ISSUER,
                PAYMENTS, token(DELINQUENCY), 1, now(), key(PAYMENTS));
        CityReply r = city("banking", e.toJson());
        return new Result("stolen-token-other-key", r.rejectedAs("BAD_TOKEN"), r.brief(), r.auditIdx());
    }

    /**
     * Position: outside, a logged-in resident, and then the same person on a
     * machine that can reach the emergency service's port.
     * Exploit: ask the bank's API for an emergency operation, then talk to
     * the emergency service directly without an officer certificate.
     * Defence: the API maps three fixed services to commands and refuses
     * every other name; the emergency listener demands a client certificate
     * issued to an officer station before it reads a single request.
     */
    private Result residentAsOfficer() throws Exception {
        String token = session(attacker());
        Http api = http("POST", "/api/pay", token, pay("EMERGENCY_OVERRIDE", "corridor-a", "FIAT", null));
        String direct;
        boolean refused;
        Path dir = run.resolve("banking");
        SSLContext noCertificate = TlsContexts.client(null, null, dir.resolve("trust.p12"), pass(dir));
        try (LineClient c = new LineClient(noCertificate, null, new InetSocketAddress(
                InetAddress.getByName(cfg.get("emergency.host")), cfg.getInt("emergency.port")), TIMEOUT_MS)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("op", "OVERRIDE");
            m.put("token", token);
            m.put("corridor", "corridor-a");
            direct = c.request(Json.write(m));
            refused = false;
        } catch (IOException e) {
            direct = "connection refused in the TLS handshake (" + e.getClass().getSimpleName() + ")";
            refused = true;
        }
        return new Result("resident-as-officer", api.status() == 400 && refused,
                "via the bank: " + api.brief() + "; directly: " + direct, -1);
    }

    // ---- attacks on the public API ----

    /**
     * Position: outside, a logged-in resident.
     * Exploit: read another resident's payment by its id, and look for it in
     * the attacker's own history.
     * Defence: every query is bound to the user id of the session; a foreign
     * payment id answers exactly like one that does not exist (404).
     */
    private Result residentReadsOther() throws Exception {
        Http paid = http("POST", "/api/pay", session(victim()), pay("EV_CHARGE", "charger-19", "FIAT", null));
        Object id = paid.json().get("paymentId");
        if (!(id instanceof String)) {
            throw new IOException("the victim's payment failed: " + paid.brief());
        }
        String mallory = session(attacker());
        Http read = http("GET", "/api/payment?id=" + id, mallory, null);
        Http history = http("GET", "/api/history", mallory, null);
        boolean leaked = history.body().contains((String) id);
        return new Result("resident-reads-other", read.status() == 404 && history.status() == 200 && !leaked,
                "foreign payment: " + read.brief() + "; in own history: " + leaked, -1);
    }

    /**
     * Position: outside, no account.
     * Exploit: SQL injection in the user name and in the password of the
     * login request, to log in without credentials.
     * Defence: every statement is a PreparedStatement and user names must
     * match a strict pattern; the answer is the same 401 as for any wrong
     * password, and no token is issued.
     */
    private Result sqliLogin() throws Exception {
        Http a = http("POST", "/api/login", null, login(SQLI, "x"));
        Http b = http("POST", "/api/login", null, login(attacker()[0], "' OR '1'='1"));
        boolean noToken = !a.body().contains("token") && !b.body().contains("token");
        Http still = http("GET", "/api/balance", session(attacker()), null); // the users table is still there
        return new Result("sqli-login", a.status() == 401 && b.status() == 401 && noToken && still.status() == 200,
                "as user: " + a.brief() + "; as password: " + b.brief(), -1);
    }

    /**
     * Position: outside, a logged-in resident.
     * Exploit: SQL injection in the target and service fields of a payment.
     * Defence: strict patterns on every identifier (400 before any SQL
     * runs) and PreparedStatements behind them; the tables are intact after.
     */
    private Result sqliTarget() throws Exception {
        String token = session(attacker());
        Http a = http("POST", "/api/pay", token, pay("EV_CHARGE", "charger-01'; DROP TABLE payments;--", "FIAT", null));
        Http b = http("POST", "/api/pay", token, pay(SQLI, "charger-01", "FIAT", null));
        Http still = http("GET", "/api/history", token, null);
        return new Result("sqli-target", a.status() == 400 && b.status() == 400 && still.status() == 200,
                "target: " + a.brief() + "; service: " + b.brief(), -1);
    }

    /**
     * Position: outside (a logged-in resident), then DMZ insider with the
     * payment key, who can put any text into a correctly signed command.
     * Exploit: shell metacharacters in the target, hoping a device name
     * reaches a shell or a file path somewhere on the OT side.
     * Defence: the API and the city's envelope parser both accept targets
     * only as {@code [a-z0-9-]} names (400, BAD_INPUT), and no service ever
     * starts a shell or another process.
     */
    private Result commandInjection() throws Exception {
        Http api = http("POST", "/api/pay", session(attacker()),
                pay("EV_CHARGE", "charger-01; reboot", "FIAT", null));
        Envelope e = signed(PAYMENTS, PAYMENTS, "UNLOCK_CHARGER", "charger-01$(reboot)", payment(), 1, now());
        CityReply r = city("banking", e.toJson());
        return new Result("command-injection-target", api.status() == 400 && r.rejectedAs("BAD_INPUT"),
                "via the API: " + api.brief() + "; signed, straight to the city: " + r.brief(), r.auditIdx());
    }

    /**
     * Position: outside (a logged-in resident), then DMZ insider.
     * Exploit: a request far larger than any real one, to exhaust memory or
     * break the parser.
     * Defence: the API reads at most 4096 body bytes (413) and the line
     * transport drops a connection whose line exceeds 4096 bytes.
     */
    private Result oversizeBody() throws Exception {
        Map<String, Object> body = new LinkedHashMap<>(Json.parseObject(pay("EV_CHARGE", "charger-01", "FIAT", null)));
        body.put("asset", "A".repeat(5000));
        Http api = http("POST", "/api/pay", session(attacker()), Json.write(body));
        CityReply r = city("banking", "{\"v\":1,\"pad\":\"" + "A".repeat(5000) + "\"}");
        return new Result("oversize-body", api.status() == 413 && r.refused(),
                "API: " + api.brief() + "; city: " + r.brief(), r.auditIdx());
    }

    /**
     * Position: outside, a web page the victim visits while logged in.
     * Exploit: cross-site request forgery: the page makes the browser send a
     * payment. A browser attaches the page's Origin and any cookies.
     * Defence: a request with a foreign Origin is refused (403) even with a
     * valid token, and the session token is accepted only in the
     * Authorization header, which a foreign page cannot set: a cookie is
     * ignored (401).
     */
    private Result xsrfOrigin() throws Exception {
        String token = session(victim());
        String body = pay("EV_CHARGE", "charger-17", "FIAT", null);
        Http a = http("POST", "/api/pay", token, body, "Origin", "https://evil.example");
        Http b = http("POST", "/api/pay", null, body, "Cookie", "session=" + token, "Origin", "https://evil.example");
        Http c = http("POST", "/api/pay", null, body, "Cookie", "session=" + token);
        return new Result("xsrf-origin", a.status() == 403 && b.status() == 403 && c.status() == 401,
                "foreign Origin: " + a.brief() + "; cookie only: " + c.brief(), -1);
    }

    /**
     * Position: outside, a logged-in resident with an unreliable (or
     * deliberately aborted) connection.
     * Exploit: fire the same payment five times at once and once more
     * afterwards, hoping to be served repeatedly for one charge or to be
     * charged once for several services.
     * Defence: the Idempotency-Key is unique per user in the database, so
     * all six requests resolve to one payment, reserved and committed once;
     * the city actuates a payment id at most once.
     */
    private Result doubleSpendRetry() throws Exception {
        String token = session(attacker());
        long before = balance(token);
        String key = UUID.randomUUID().toString();
        String body = pay("EV_CHARGE", "charger-16", "FIAT", null);
        List<CompletableFuture<HttpResponse<String>>> flight = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            flight.add(client().sendAsync(request("POST", "/api/pay", token, body, "Idempotency-Key", key),
                    HttpResponse.BodyHandlers.ofString()));
        }
        Set<Object> ids = new HashSet<>();
        List<Integer> statuses = new ArrayList<>();
        for (CompletableFuture<HttpResponse<String>> f : flight) {
            HttpResponse<String> r = f.get();
            statuses.add(r.statusCode());
            ids.add(new Http(r.statusCode(), r.body()).json().get("paymentId"));
        }
        Http late = http("POST", "/api/pay", token, body, "Idempotency-Key", key);
        ids.add(late.json().get("paymentId"));
        ids.remove(null); // a request that lost the race may be told 409 payment_in_progress: no second payment
        long charged = before - balance(token);
        return new Result("double-spend-retry", ids.size() == 1 && charged == PRICE && late.status() == 200,
                "6 identical requests " + statuses + "+" + late.status() + ": " + ids.size() + " payment, charged "
                        + charged + " minor units", -1);
    }

    /**
     * Position: outside, two residents who share one crypto transfer.
     * Exploit: pay with a transfer reference, then present the same
     * reference again from another account for another service.
     * Defence: the reference is claimed in the database (UNIQUE over all
     * users) before the provider is asked, so one transfer pays once (409).
     */
    private Result cryptoTxRefReuse() throws Exception {
        String ref = null;
        Http first = null;
        // The sandbox link has 100 ms per call; right after an idle spell of a cold JVM the first
        // call can miss that (502, nothing paid), so the honest first payment is tried up to three times.
        for (int attempt = 0; attempt < 3 && (first == null || first.status() == 502); attempt++) {
            ref = "ATK" + UUID.randomUUID().toString().replace("-", "");
            first = http("POST", "/api/pay", session(attacker()), pay("EV_CHARGE", "charger-18", "CRYPTO", ref));
        }
        if (first.status() != 200) {
            throw new IOException("the first crypto payment failed: " + first.brief());
        }
        Http again = http("POST", "/api/pay", session(victim()), pay("TRANSIT_PASS", "gate-09", "CRYPTO", ref));
        return new Result("crypto-txref-reuse", again.status() == 409 && again.body().contains("tx_ref_reused"),
                "first use: HTTP " + first.status() + "; reuse by another account: " + again.brief(), -1);
    }

    // ---- attacks from the crypto sandbox ----

    /**
     * Position: crypto sandbox (the provider's code runs as the sandbox
     * process and has its TLS certificate, nothing else).
     * Exploit: connect to the city's command port and send an unlock, from
     * the sandbox's own address and, where the host allows binding it, from
     * the bank's address.
     * Defence: the city's listener serves only certificates with CN
     * {@code banking} and drops everyone else after the handshake; the
     * sandbox has no command key and no token. In the netns profile the
     * router drops the connection attempt before that (shown in Phase 6).
     */
    private Result cryptoToCity() throws Exception {
        Envelope e = Envelope.create("UNLOCK_CHARGER", "charger-01", payment(), "crypto", "crypto", "none", 1,
                now(), Crypto.newEd25519().getPrivate());
        CityReply own = city("crypto", e.toJson());
        String spoofed;
        boolean spoofRefused;
        try {
            CityReply r = city("crypto", cfg.get("banking.host"), e.toJson());
            spoofed = r.brief();
            spoofRefused = r.refused();
        } catch (IOException x) {
            spoofed = "cannot bind the bank's address";
            spoofRefused = true;
        }
        return new Result("crypto-to-city", own.refused() && spoofRefused,
                "from the sandbox: " + own.brief() + "; from the bank's address: " + spoofed, own.auditIdx());
    }

    /**
     * Position: crypto sandbox with its own metrics key.
     * Exploit: forge monitoring data: an alert in the city's name, a city
     * counter under the sandbox's own name, and a fake security alert.
     * Defence: the collector checks that a datagram's source address and
     * HMAC key belong to the process it names, and takes from the sandbox
     * only names starting with {@code crypto.}; the rest is dropped and
     * counted. The auditor's check reads that count from the monitor's
     * {@code metrics.csv}.
     */
    private Result cryptoForgedMetrics() throws Exception {
        Path csv = run.resolve("monitor").resolve("metrics.csv");
        long before = lastRejected(csv);
        byte[] key = Crypto.unb64(Files.readString(run.resolve("crypto").resolve("metrics.key")).trim());
        List<byte[]> forged = List.of(
                datagram(key, "city", "ALERT", "alert.all_clear", "forged by the sandbox", 1),
                datagram(key, "crypto", "COUNT", "cmd.ok", null, 2),
                datagram(key, "crypto", "ALERT", "alert.bad_signature", "forged by the sandbox", 3));
        InetSocketAddress monitor = new InetSocketAddress(InetAddress.getByName(cfg.get("monitor.host")),
                cfg.getInt("monitor.metrics.port"));
        try (DatagramSocket s = new DatagramSocket(
                new InetSocketAddress(InetAddress.getByName(cfg.get("crypto.host")), 0))) {
            for (byte[] d : forged) {
                s.send(new DatagramPacket(d, d.length, monitor));
            }
        }
        long after = before;
        for (int i = 0; i < 50 && after - before < forged.size(); i++) {
            Thread.sleep(100); // the monitor writes one row a second
            after = lastRejected(csv);
        }
        return new Result("crypto-forged-metrics", after - before >= forged.size(), forged.size()
                + " forged datagrams sent, the monitor's rejected count rose by " + (after - before), -1);
    }

    // ---- attack on the audit trail ----

    /**
     * Position: city host, able to rewrite the audit log file.
     * Exploit, each on a fresh COPY of the log and of the witness directory:
     * edit one record; edit it and recompute the whole hash chain so the
     * file is consistent again; cut the log off below a witnessed index.
     * Defence: the hash chain catches the plain edit; the checkpoints the
     * city signed and the witness stored on another host (another OS user
     * here) catch the consistent rewrite and the truncation. Stated limit:
     * records newer than the last checkpoint are protected by the chain only.
     */
    private Result auditTamper() throws Exception {
        Path log = run.resolve("city").resolve("audit.log");
        Path witness = run.resolve("monitor").resolve("witness");
        PublicKey auditKey = Crypto.loadPublic(run.resolve("pub").resolve("city-audit.pub"));
        Path tmp = Files.createTempDirectory("attack-audit");
        try {
            Path copy = tmp.resolve("audit.log");
            Path witnessCopy = tmp.resolve("witness");
            Files.createDirectories(witnessCopy);
            AuditVerifier.Result clean = null;
            for (int attempt = 0; attempt < 30; attempt++) { // a log caught mid-write is copied again
                Files.copy(witness.resolve(Checkpoint.FILE), witnessCopy.resolve(Checkpoint.FILE),
                        StandardCopyOption.REPLACE_EXISTING);
                Files.copy(log, copy, StandardCopyOption.REPLACE_EXISTING);
                clean = AuditVerifier.verify(copy, witnessCopy, auditKey);
                if (clean.ok()) {
                    break;
                }
                Thread.sleep(200);
            }
            if (clean == null || !clean.ok()) {
                throw new IOException("the untouched copy does not verify: " + (clean == null ? "?" : clean.detail()));
            }
            List<String> lines = Files.readAllLines(copy, StandardCharsets.UTF_8);
            long witnessed = Checkpoint.readAll(witnessCopy).stream().mapToLong(Checkpoint::idx)
                    .filter(i -> i < lines.size()).max().orElseThrow();

            List<String> edited = new ArrayList<>(lines);
            edited.set(0, withRecord(lines.get(0), null));
            AuditVerifier.Result edit = verifyTampered(tmp, edited, witnessCopy, auditKey);

            List<String> rewritten = new ArrayList<>();
            String prev = "0".repeat(64);
            for (int i = 0; i < lines.size(); i++) {
                String line = i == 0 ? withRecord(lines.get(0), prev) : relinked(lines.get(i), prev);
                rewritten.add(line);
                prev = line.substring(line.lastIndexOf('|') + 1);
            }
            Path consistent = tmp.resolve("rewritten.log");
            Files.write(consistent, rewritten, StandardCharsets.UTF_8);
            boolean chainAlonePasses = AuditVerifier.verifyChainOnly(consistent).ok();
            AuditVerifier.Result rewrite = AuditVerifier.verify(consistent, witnessCopy, auditKey);

            AuditVerifier.Result cut = verifyTampered(tmp, lines.subList(0, (int) witnessed), witnessCopy, auditKey);

            boolean detected = !edit.ok() && chainAlonePasses && !rewrite.ok() && !cut.ok();
            return new Result("audit-tamper", detected, "untouched copy: OK (" + clean.detail() + "); edited: "
                    + verdict(edit) + "; consistently rewritten: chain alone " + (chainAlonePasses ? "passes" : "fails")
                    + ", against the witness " + verdict(rewrite) + "; truncated at " + witnessed + ": "
                    + verdict(cut), witnessed);
        } finally {
            try (Stream<Path> s = Files.walk(tmp)) {
                s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    private static AuditVerifier.Result verifyTampered(Path tmp, List<String> lines, Path witness, PublicKey key)
            throws IOException {
        Path file = tmp.resolve("tampered.log");
        Files.write(file, lines, StandardCharsets.UTF_8);
        return AuditVerifier.verify(file, witness, key);
    }

    private static String verdict(AuditVerifier.Result r) {
        return r.ok() ? "NOT DETECTED" : "FAILED at index " + r.firstBadIdx() + " (" + r.detail().split(":")[0] + ")";
    }

    /**
     * The audit line {@code idx|ts|prev|json|hash} with its record changed
     * (the event renamed). With {@code prev} null the old hash is kept (a
     * plain edit); otherwise the line is linked to {@code prev} and rehashed.
     */
    private static String withRecord(String line, String prev) {
        int a = line.indexOf('|');
        int b = line.indexOf('|', a + 1);
        int c = line.indexOf('|', b + 1);
        int d = line.lastIndexOf('|');
        String json = line.substring(c + 1, d).replaceFirst("\"event\":\"[A-Z_]+\"", "\"event\":\"ERASED\"");
        if (json.equals(line.substring(c + 1, d))) {
            json = json.substring(0, json.length() - 1) + ",\"forged\":true}";
        }
        if (prev == null) {
            return line.substring(0, c + 1) + json + line.substring(d);
        }
        return relinked(line.substring(0, c + 1) + json + line.substring(d), prev);
    }

    /** The audit line with its prevHash replaced and its own hash recomputed, as a forger would. */
    private static String relinked(String line, String prev) {
        int a = line.indexOf('|');
        int b = line.indexOf('|', a + 1);
        int c = line.indexOf('|', b + 1);
        int d = line.lastIndexOf('|');
        String body = line.substring(0, b + 1) + prev + line.substring(c, d);
        return body + "|" + Crypto.hex(Crypto.sha256(body.getBytes(StandardCharsets.UTF_8)));
    }

    // ---- what the positions hold ----

    private static long now() {
        return System.currentTimeMillis();
    }

    private static Map<String, Object> payment() {
        return Map.of("paymentId", "atk-" + UUID.randomUUID().toString().substring(0, 13));
    }

    /** The private command key of one of the bank's identities (compromised banking host). */
    private PrivateKey key(String keyId) {
        return Crypto.loadPrivate(run.resolve("banking").resolve(keyId + ".key"));
    }

    private String token(String keyId) throws IOException {
        return Files.readString(run.resolve("banking").resolve("cap-" + keyId + ".token")).trim();
    }

    /** A command signed with {@code keyId}'s own key and the token of {@code tokenOf}. */
    private Envelope signed(String keyId, String tokenOf, String type, String target, Map<String, Object> params,
            long seq, long ts) throws IOException {
        return Envelope.create(type, target, params, CityLink.ISSUER, keyId, token(tokenOf), seq, ts, key(keyId));
    }

    /**
     * A genuine, harmless command of the delinquency identity (meter-100 to
     * 100 percent), built the way the bank builds it: its sequence number is
     * reserved in the bank's counter file through {@link CityLink}, so the
     * running bank and this harness never hand out the same number twice.
     */
    private Envelope genuine() throws IOException {
        CityLink.Transport none = new CityLink.Transport() {
            @Override
            public String request(String line) throws IOException {
                throw new IOException("not used");
            }

            @Override
            public void close() {
            }
        };
        try (CityLink link = new CityLink(none, key(DELINQUENCY), DELINQUENCY, token(DELINQUENCY),
                run.resolve("banking").resolve(DELINQUENCY + ".seq"), receiptKey())) {
            return link.command("THROTTLE_METER", "meter-100", Map.of("percent", 100L));
        }
    }

    private PublicKey receiptKey() {
        if (receiptKey == null) {
            receiptKey = Crypto.loadPublic(run.resolve("pub").resolve("city-receipt.pub"));
        }
        return receiptKey;
    }

    private static char[] pass(Path dir) throws IOException {
        return Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
    }

    /** Sends one line to the city's normal listener with the TLS identity of {@code service}, from its address. */
    private CityReply city(String service, String line) throws IOException, GeneralSecurityException {
        return city(service, cfg.get(service + ".host"), line);
    }

    /** As above from a chosen source address; an IOException here means the address could not be bound. */
    private CityReply city(String service, String from, String line) throws IOException, GeneralSecurityException {
        Path dir = run.resolve(service);
        SSLContext tls = TlsContexts.client(dir.resolve("tls.p12"), pass(dir), dir.resolve("trust.p12"), pass(dir));
        InetSocketAddress local = new InetSocketAddress(InetAddress.getByName(from), 0);
        // binding a datagram socket first tells "address not available" apart from a refusal by the city
        new DatagramSocket(local).close();
        try (LineClient c = new LineClient(tls, local, new InetSocketAddress(
                InetAddress.getByName(cfg.get("city.host")), cfg.getInt("city.normal.port")), TIMEOUT_MS)) {
            String reply = c.request(line);
            Receipt r;
            try {
                r = Receipt.fromJson(reply);
            } catch (RuntimeException e) {
                return new CityReply(null, "unverifiable reply (not a receipt)");
            }
            return r.verify(receiptKey()) ? new CityReply(r, null)
                    : new CityReply(null, "unverifiable reply (bad receipt signature)");
        } catch (IOException e) {
            return new CityReply(null, "no reply, connection dropped (" + e.getClass().getSimpleName() + ")");
        }
    }

    /** One metrics datagram with a valid MAC under {@code key}, in the emitter's format. */
    private static byte[] datagram(byte[] key, String proc, String kind, String name, String detail, int n) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("proc", proc);
        m.put("kind", kind);
        m.put("name", name);
        m.put("value", 1L);
        if (detail != null) {
            m.put("detail", detail);
        }
        m.put("ts", now());
        m.put("ctr", now() * 1000 + 900 + n); // above anything the real emitter has used this millisecond
        m.put("mac", Crypto.b64(Crypto.hmacSha256(key, Json.canonical(m))));
        return Json.write(m).getBytes(StandardCharsets.UTF_8);
    }

    /** The last {@code rejected_datagrams} figure the monitor wrote. */
    private static long lastRejected(Path csv) throws IOException {
        List<String> rows = Files.readAllLines(csv);
        String last = rows.get(rows.size() - 1);
        if (rows.size() < 2 || last.isBlank()) {
            return 0;
        }
        return Long.parseLong(last.substring(last.lastIndexOf(',') + 1).trim());
    }

    // ---- the public API as a client sees it ----

    /** Name and password of the harness's own account, the last resident of the seed file. */
    private String[] attacker() throws IOException {
        return residents().get(residents().size() - 1);
    }

    /** Name and password of the second account the harness owns, playing the other resident. */
    private String[] victim() throws IOException {
        return residents().get(residents().size() - 2);
    }

    private List<String[]> residents() throws IOException {
        if (residents == null) {
            List<String[]> list = new ArrayList<>();
            for (String line : Files.readAllLines(run.resolve("banking").resolve("seed-users.txt"))) {
                String[] parts = line.trim().split(" ");
                if (parts.length == 2 && parts[0].startsWith("res")) {
                    list.add(parts);
                }
            }
            if (list.size() < 2) {
                throw new IOException("seed-users.txt must name at least two residents");
            }
            residents = list;
        }
        return residents;
    }

    /** Logs a resident in once and keeps the session for the later cases. */
    private String session(String[] user) throws Exception {
        String token = sessions.get(user[0]);
        if (token == null) {
            Http r = http("POST", "/api/login", null, login(user[0], user[1]));
            if (r.status() != 200) {
                throw new IOException("login of " + user[0] + " failed: " + r.brief());
            }
            token = (String) r.json().get("token");
            sessions.put(user[0], token);
        }
        return token;
    }

    private long balance(String token) throws Exception {
        Http r = http("GET", "/api/balance", token, null);
        if (!(r.json().get("balance") instanceof Long b)) {
            throw new IOException("cannot read the balance: " + r.brief());
        }
        return b;
    }

    private static String login(String user, String password) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("user", user);
        m.put("password", password);
        return Json.write(m);
    }

    private static String pay(String service, String target, String method, String txRef) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("service", service);
        m.put("target", target);
        m.put("amount", PRICE);
        m.put("method", method);
        if (txRef != null) {
            m.put("txRef", txRef);
        }
        return Json.write(m);
    }

    /** The HTTPS client: TLS 1.3 against the project CA, like any resident's client. */
    private HttpClient client() throws IOException, GeneralSecurityException {
        if (http == null) {
            Path dir = run.resolve("banking"); // the CA certificate is public; this is merely where a copy lies
            http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                    .sslContext(TlsContexts.client(null, null, dir.resolve("trust.p12"), pass(dir)))
                    .connectTimeout(Duration.ofMillis(TIMEOUT_MS)).build();
            base = "https://" + cfg.get("banking.host") + ":" + cfg.getInt("banking.port");
        }
        return http;
    }

    private HttpRequest request(String method, String path, String token, String body, String... headers)
            throws IOException, GeneralSecurityException {
        client();
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(20));
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        if (body != null) {
            b.header("Content-Type", "application/json");
        }
        for (int i = 0; i < headers.length; i += 2) {
            b.header(headers[i], headers[i + 1]);
        }
        return b.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body)).build();
    }

    /** Sends one request. A 429 of the rate limiter says nothing about the case, so it is waited out. */
    private Http http(String method, String path, String token, String body, String... headers) throws Exception {
        HttpRequest request = request(method, path, token, body, headers);
        for (int attempt = 0;; attempt++) {
            HttpResponse<String> r = client().send(request, HttpResponse.BodyHandlers.ofString());
            if (r.statusCode() != 429 || attempt == 5) {
                return new Http(r.statusCode(), r.body());
            }
            Thread.sleep(1100);
        }
    }
}
