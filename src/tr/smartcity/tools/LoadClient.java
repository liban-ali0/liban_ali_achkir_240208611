package tr.smartcity.tools;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.LockSupport;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;

/**
 * Load generator for the public API: the legitimate workload of spec
 * section 8.1 and, optionally, an HTTP flood beside it.
 *
 * <pre>
 * LoadClient --config config/hardened.properties --rate 200 --users 50 --seconds 120 --warmup 20
 *            --mix ev=70,transit=15,utility=10,crypto=5 --seed 1 --out requests.csv
 *            [--flood 256] [--flood-sources 1] [--legit-sources 50] [--summary file]
 *            [--legit-source 127.0.98.1] [--flood-source 127.0.99.1]
 * </pre>
 *
 * <p><b>Legitimate users.</b> The first {@code --users} residents of
 * {@code <runDir>/banking/seed-users.txt} log in once before anything is
 * measured (password hashing is slow by design; two logins run at a time,
 * which respects the bank's per-source login limits). Each user sends from
 * its own loopback address 127.0.98.x, so the per-address rate limiter sees
 * 50 clients and not one; {@code --legit-sources S} puts the users behind S
 * shared addresses instead (a campus NAT). Connections are kept alive.
 * {@code --legit-source A} and {@code --flood-source A} choose other source
 * addresses: A is the first address and the following ones count upwards
 * ({@code 10.50.0.101} with 50 users gives .101 to .150); written as
 * {@code A/len} the range must also stay inside that network. The host must
 * own the addresses; if the first one cannot be bound, no source is forced.
 *
 * <p><b>Open loop.</b> Arrivals are a Poisson process of {@code --rate}
 * requests a second, drawn from the seeded generator together with the user,
 * the flow, the target and the amount, and fired by the clock: a slow server
 * does not lower the offered rate. Latency is counted from the instant a
 * request was <em>due</em> to the instant its complete answer was read, so
 * time lost waiting in this client counts against the server too. For the
 * actuating flows an answer is a success only if it is {@code COMMITTED}
 * and carries a receipt that verifies under the city's key.
 *
 * <p><b>Flows</b> ({@code --mix}, weights): {@code ev} fiat EV charging (the
 * primary benchmark), {@code transit} fiat transit pass, {@code utility}
 * fiat payment on the user's utility debt (needs
 * {@code banking.seed.utilityDueMinor} in the bank's profile), {@code crypto}
 * EV charging paid through the crypto sandbox.
 *
 * <p><b>Flood</b> ({@code --flood N}): N attacker connections from
 * 127.0.99.x ({@code --flood-sources} addresses, default one) that hold no
 * account and send requests as fast as the server answers them, nine
 * unauthenticated reads to one login attempt with made-up credentials. The
 * flood runs for the measured window only.
 *
 * <p><b>Output.</b> {@code --out}: one CSV row per legitimate request
 * ({@code t_ms} relative to the start of the measured window, negative
 * during warm-up). The summary (printed, and written as {@code key=value}
 * lines to {@code --summary}) covers the measured window only: per flow
 * sent, ok and p50/p95/p99 of the successful requests; offered rate;
 * successful throughput; error rate (everything that was not a success);
 * the share of legitimate requests refused with 429 or 503; and for the
 * flood the share of its requests that got past both (the attacker-pass
 * share). The line {@code MEASURE_START <epoch ms>} is printed when the
 * warm-up ends, so that an orchestrator can align its own measurements.
 */
public final class LoadClient {
    /** The flows in report order. */
    public static final List<String> FLOWS = List.of("ev", "transit", "utility", "crypto");

    private static final int REQUEST_TIMEOUT_S = 5;
    private static final int LOGIN_TRIES = 6;
    private static final int MAX_USERS = 100; // residents 001..100 own a meter, which the utility flow needs
    private static final int MAX_IN_FLIGHT = 20_000;
    private static final String USAGE = "usage: LoadClient --config <file> [--rate 200] [--users 50] [--seconds 120]"
            + " [--warmup 20] [--mix ev=70,transit=15,utility=10,crypto=5] [--seed 1] [--out requests.csv]"
            + " [--summary file] [--flood N] [--flood-sources 1] [--legit-sources USERS]"
            + " [--legit-source ADDR[/LEN]] [--flood-source ADDR[/LEN]]";
    /** First source address of the legitimate users unless {@code --legit-source} names another. */
    public static final String DEFAULT_LEGIT_SOURCE = "127.0.98.1";
    /** First source address of the flood unless {@code --flood-source} names another. */
    public static final String DEFAULT_FLOOD_SOURCE = "127.0.99.1";

    /** What to run; see the class comment. {@code out} and {@code summary} may be null. */
    public record Options(Config cfg, double rate, int users, int seconds, int warmup, Map<String, Integer> mix,
            long seed, Path out, Path summary, int flood, int floodSources, int legitSources, String legitSource,
            String floodSource) {
        /** The default load (rate, users, duration, warm-up, mix, seed) for the deployment the profile describes. */
        public static Options defaults(Config cfg) {
            Map<String, Integer> mix = new LinkedHashMap<>();
            mix.put("ev", 70);
            mix.put("transit", 15);
            mix.put("utility", 10);
            mix.put("crypto", 5);
            return new Options(cfg, 200, 50, 120, 20, mix, 1, null, null, 0, 1, 0, DEFAULT_LEGIT_SOURCE,
                    DEFAULT_FLOOD_SOURCE);
        }

        /** A copy with other load figures. */
        public Options load(double rate, int users, int seconds, int warmup) {
            return new Options(cfg, rate, users, seconds, warmup, mix, seed, out, summary, flood, floodSources,
                    legitSources, legitSource, floodSource);
        }

        /** A copy with a flood of {@code connections} attacker connections from {@code sources} addresses. */
        public Options flood(int connections, int sources) {
            return new Options(cfg, rate, users, seconds, warmup, mix, seed, out, summary, connections, sources,
                    legitSources, legitSource, floodSource);
        }

        /** A copy with other first source addresses ({@code ADDR} or {@code ADDR/LEN}) for the users and the flood. */
        public Options sources(String legit, String attacker) {
            return new Options(cfg, rate, users, seconds, warmup, mix, seed, out, summary, flood, floodSources,
                    legitSources, legit, attacker);
        }

        /** A copy that writes the request rows and the summary to these files (null: not written). */
        public Options files(Path requests, Path summaryFile) {
            return new Options(cfg, rate, users, seconds, warmup, mix, seed, requests, summaryFile, flood,
                    floodSources, legitSources, legitSource, floodSource);
        }
    }

    /** Figures of one flow over the measured window; percentiles are of the successful requests, in ms. */
    public record FlowStats(long sent, long ok, double p50Ms, double p95Ms, double p99Ms) {
    }

    /**
     * The result of a run, measured window only. {@code flows} has one entry
     * per flow that was sent plus {@code all}. Shares are fractions 0..1;
     * {@code floodPassShare} is the share of flood requests answered with
     * anything but 429 or 503.
     */
    public record Summary(Map<String, FlowStats> flows, double offeredRps, double okRps, double errorShare,
            double rejectedShare, double share429, double share503, double pendingShare, long floodSent,
            double floodRps, double floodPassShare, Map<String, Long> floodStatuses) {
        /** The summary as ordered {@code key=value} pairs (the content of the {@code --summary} file). */
        public Map<String, String> values() {
            Map<String, String> m = new LinkedHashMap<>();
            flows.forEach((flow, s) -> {
                m.put(flow + "_sent", Long.toString(s.sent()));
                m.put(flow + "_ok", Long.toString(s.ok()));
                m.put(flow + "_p50_ms", num(s.p50Ms()));
                m.put(flow + "_p95_ms", num(s.p95Ms()));
                m.put(flow + "_p99_ms", num(s.p99Ms()));
            });
            m.put("offered_rps", num(offeredRps));
            m.put("ok_rps", num(okRps));
            m.put("error_pct", num(100 * errorShare));
            m.put("legit_rejected_pct", num(100 * rejectedShare));
            m.put("legit_429_pct", num(100 * share429));
            m.put("legit_503_pct", num(100 * share503));
            m.put("legit_pending_pct", num(100 * pendingShare));
            m.put("flood_sent", Long.toString(floodSent));
            m.put("flood_rps", num(floodRps));
            m.put("flood_pass_pct", num(100 * floodPassShare));
            floodStatuses.forEach((status, n) -> m.put("flood_status_" + status, Long.toString(n)));
            return m;
        }

        private static String num(double v) {
            return Double.isNaN(v) ? "" : String.format(Locale.ROOT, "%.3f", v);
        }
    }

    /** A logged-in resident and the client bound to its source address. */
    private record User(int number, String name, String password, HttpClient client, String token) {
    }

    /** One finished legitimate request. */
    private record Row(long dueNanos, String flow, int user, int status, long latencyNanos, String outcome) {
    }

    private final Options o;
    private final PrintStream log;
    private final String base;
    private final SSLContext tls;
    private final PublicKey receiptKey;
    private final ConcurrentLinkedQueue<Row> rows = new ConcurrentLinkedQueue<>();
    private final AtomicInteger inFlight = new AtomicInteger();
    private final AtomicLong txRefs = new AtomicLong();
    private final String txRefPrefix = "LC" + Long.toHexString(System.currentTimeMillis());
    private final Map<String, LongAdder> floodStatuses = new java.util.concurrent.ConcurrentHashMap<>();
    private volatile boolean flooding;

    private LoadClient(Options o, PrintStream log) throws IOException, GeneralSecurityException {
        if (o.rate() <= 0 || o.users() < 1 || o.users() > MAX_USERS || o.seconds() < 1 || o.warmup() < 0
                || o.flood() < 0 || o.floodSources() < 1 || o.floodSources() > 250 || o.legitSources() < 0
                || o.mix().isEmpty() || !FLOWS.containsAll(o.mix().keySet())
                || o.mix().values().stream().anyMatch(w -> w < 0) || o.mix().values().stream().allMatch(w -> w == 0)) {
            throw new IllegalArgumentException("bad options (users 1.." + MAX_USERS + ", flows " + FLOWS + ")");
        }
        int legit = o.legitSources() == 0 ? o.users() : Math.min(o.legitSources(), o.users());
        sourceAddress(o.legitSource(), legit - 1); // both ranges are checked before anything is sent
        sourceAddress(o.floodSource(), o.floodSources() - 1);
        this.o = o;
        this.log = log;
        Path run = Path.of(o.cfg().get("runDir"));
        Path dir = run.resolve("banking"); // the CA certificate is public; this is where a copy of it lies
        char[] pass = Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
        this.tls = TlsContexts.client(null, null, dir.resolve("trust.p12"), pass);
        this.receiptKey = Crypto.loadPublic(run.resolve("pub").resolve("city-receipt.pub"));
        this.base = "https://" + o.cfg().get("banking.host") + ":" + o.cfg().getInt("banking.port");
    }

    /**
     * Runs the workload to its end and returns the summary; progress goes to
     * {@code log}. Throws if the users cannot be logged in (the services are
     * not up, or the seed file is missing).
     */
    public static Summary run(Options options, PrintStream log)
            throws IOException, GeneralSecurityException, InterruptedException {
        return new LoadClient(options, log).run();
    }

    /** Command line; see the class comment. Exits 2 on bad usage and 1 if the run could not be made. */
    public static void main(String[] args) {
        Options o;
        try {
            o = parse(args);
        } catch (RuntimeException e) {
            System.err.println(USAGE);
            System.exit(2);
            return;
        }
        try {
            run(o, System.out);
            System.exit(0);
        } catch (Exception e) {
            System.err.println("load: " + e);
            System.exit(1);
        }
    }

    /** Parses the command line; throws IllegalArgumentException (or a subclass) on anything unexpected. */
    static Options parse(String[] args) {
        Map<String, String> a = new LinkedHashMap<>();
        for (int i = 0; i < args.length; i += 2) {
            if (!args[i].startsWith("--") || i + 1 >= args.length) {
                throw new IllegalArgumentException(args[i]);
            }
            a.put(args[i].substring(2), args[i + 1]);
        }
        Options d = Options.defaults(Config.load(Path.of(a.remove("config"))));
        Map<String, Integer> mix = d.mix();
        if (a.containsKey("mix")) {
            mix = new LinkedHashMap<>();
            for (String part : a.remove("mix").split(",")) {
                String[] kv = part.split("=");
                mix.put(kv[0], Integer.parseInt(kv[1]));
            }
        }
        Options o = new Options(d.cfg(), Double.parseDouble(take(a, "rate", "200")),
                Integer.parseInt(take(a, "users", "50")), Integer.parseInt(take(a, "seconds", "120")),
                Integer.parseInt(take(a, "warmup", "20")), mix, Long.parseLong(take(a, "seed", "1")),
                a.containsKey("out") ? Path.of(a.remove("out")) : null,
                a.containsKey("summary") ? Path.of(a.remove("summary")) : null,
                Integer.parseInt(take(a, "flood", "0")), Integer.parseInt(take(a, "flood-sources", "1")),
                Integer.parseInt(take(a, "legit-sources", "0")), take(a, "legit-source", DEFAULT_LEGIT_SOURCE),
                take(a, "flood-source", DEFAULT_FLOOD_SOURCE));
        if (!a.isEmpty()) {
            throw new IllegalArgumentException("unknown options " + a.keySet());
        }
        return o;
    }

    private static String take(Map<String, String> args, String key, String dflt) {
        String v = args.remove(key);
        return v == null ? dflt : v;
    }

    // ---- the run ----

    private Summary run() throws IOException, InterruptedException {
        ExecutorService callbacks = Executors.newFixedThreadPool(8, daemon("load-callback"));
        List<User> users = login(callbacks);
        log.printf(Locale.ROOT, "load: %d users logged in; %.0f req/s for %d s after %d s warm-up, flood %d%n",
                users.size(), o.rate(), o.seconds(), o.warmup(), o.flood());

        Random random = new Random(o.seed());
        long start = System.nanoTime();
        long measureFrom = start + TimeUnit.SECONDS.toNanos(o.warmup());
        long end = measureFrom + TimeUnit.SECONDS.toNanos(o.seconds());
        List<Thread> flooders = new ArrayList<>();
        boolean announced = false;
        // Open loop: each arrival has a due time drawn in advance; a late timer fires at once and never skips.
        for (long due = start;; due += (long) (-Math.log(1 - random.nextDouble()) / o.rate() * 1e9)) {
            if (!announced && Math.min(due, end) >= measureFrom) {
                sleepUntil(measureFrom);
                announced = true;
                log.println("MEASURE_START " + System.currentTimeMillis());
                flooders = startFlood();
            }
            if (due >= end) {
                break;
            }
            sleepUntil(due);
            fire(users.get(random.nextInt(users.size())), pick(random), random, due);
        }
        sleepUntil(end);
        flooding = false;
        long floodNanos = System.nanoTime() - measureFrom;
        for (long wait = System.nanoTime() + TimeUnit.SECONDS.toNanos(REQUEST_TIMEOUT_S + 1);
                inFlight.get() > 0 && System.nanoTime() < wait;) {
            Thread.sleep(20);
        }
        for (Thread t : flooders) {
            t.join(2000);
        }
        callbacks.shutdownNow();

        List<Row> all = new ArrayList<>(rows);
        all.sort((x, y) -> Long.compare(x.dueNanos(), y.dueNanos()));
        if (o.out() != null) {
            writeRows(all, measureFrom);
        }
        Summary s = summarise(all, measureFrom, floodNanos);
        print(s);
        if (o.summary() != null) {
            StringBuilder text = new StringBuilder();
            s.values().forEach((k, v) -> text.append(k).append('=').append(v).append('\n'));
            Files.writeString(o.summary(), text);
        }
        return s;
    }

    /** Logs every user in, two at a time, each from the address it will send from. */
    private List<User> login(ExecutorService callbacks) throws IOException, InterruptedException {
        List<String[]> seeded = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(o.cfg().get("runDir")).resolve("banking")
                .resolve("seed-users.txt"))) {
            String[] parts = line.trim().split(" ");
            if (parts.length == 2 && parts[0].startsWith("res") && seeded.size() < o.users()) {
                seeded.add(parts);
            }
        }
        if (seeded.size() < o.users()) {
            throw new IOException("seed-users.txt names only " + seeded.size() + " residents");
        }
        int sources = o.legitSources() == 0 ? o.users() : Math.min(o.legitSources(), o.users());
        boolean bind = canBind(sourceAddress(o.legitSource(), 0));
        if (!bind) {
            log.println("load: cannot bind " + o.legitSource()
                    + " here: every user shares this host's one source address");
        }
        HttpClient[] clients = new HttpClient[bind ? sources : 1];
        for (int i = 0; i < clients.length; i++) {
            HttpClient.Builder b = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).sslContext(tls)
                    .connectTimeout(Duration.ofSeconds(REQUEST_TIMEOUT_S)).executor(callbacks);
            if (bind) {
                b.localAddress(sourceAddress(o.legitSource(), i));
            }
            clients[i] = b.build();
        }
        ExecutorService pool = Executors.newFixedThreadPool(2, daemon("load-login"));
        try {
            List<Future<User>> jobs = new ArrayList<>();
            for (int i = 0; i < seeded.size(); i++) {
                int n = i;
                String[] u = seeded.get(i);
                jobs.add(pool.submit(() -> new User(n + 1, u[0], u[1], clients[n % clients.length],
                        loginOne(clients[n % clients.length], u[0], u[1]))));
            }
            List<User> users = new ArrayList<>();
            for (Future<User> f : jobs) {
                try {
                    users.add(f.get());
                } catch (java.util.concurrent.ExecutionException e) {
                    throw new IOException("login failed: " + e.getCause().getMessage(), e.getCause());
                }
            }
            return users;
        } finally {
            pool.shutdownNow();
        }
    }

    private String loginOne(HttpClient client, String name, String password) throws IOException, InterruptedException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("user", name);
        body.put("password", password);
        HttpRequest request = HttpRequest.newBuilder(URI.create(base + "/api/login"))
                .timeout(Duration.ofSeconds(20)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(Json.write(body))).build();
        String last = "";
        for (int attempt = 0; attempt < LOGIN_TRIES; attempt++) {
            try {
                HttpResponse<String> r = client.send(request, HttpResponse.BodyHandlers.ofString());
                if (r.statusCode() == 200) {
                    return (String) Json.parseObject(r.body()).get("token");
                }
                last = "HTTP " + r.statusCode() + " " + r.body();
            } catch (IOException e) {
                last = e.toString();
            }
            Thread.sleep(1000); // busy hashing, rate limited or still starting: try again shortly
        }
        throw new IOException(name + ": " + last);
    }

    private String pick(Random random) {
        int total = o.mix().values().stream().mapToInt(Integer::intValue).sum();
        int r = random.nextInt(total);
        for (Map.Entry<String, Integer> e : o.mix().entrySet()) {
            r -= e.getValue();
            if (r < 0) {
                return e.getKey();
            }
        }
        throw new IllegalStateException();
    }

    /** Sends one request without waiting for it; its row is recorded when the answer (or the failure) arrives. */
    private void fire(User user, String flow, Random random, long due) {
        Map<String, Object> body = new LinkedHashMap<>();
        boolean receipt = !flow.equals("utility");
        switch (flow) {
            case "transit" -> {
                body.put("service", "TRANSIT_PASS");
                body.put("target", String.format(Locale.ROOT, "gate-%02d", 1 + random.nextInt(10)));
            }
            case "utility" -> {
                body.put("service", "UTILITY");
                body.put("target", String.format(Locale.ROOT, "meter-%03d", user.number()));
            }
            default -> {
                body.put("service", "EV_CHARGE");
                body.put("target", String.format(Locale.ROOT, "charger-%02d", 1 + random.nextInt(20)));
            }
        }
        body.put("amount", flow.equals("utility") ? 10L : 100L + random.nextInt(401));
        body.put("method", flow.equals("crypto") ? "CRYPTO" : "FIAT");
        if (flow.equals("crypto")) {
            body.put("txRef", txRefPrefix + "x" + txRefs.incrementAndGet());
        }
        if (inFlight.incrementAndGet() > MAX_IN_FLIGHT) { // safety cap of this client, never reached in a sane run
            inFlight.decrementAndGet();
            rows.add(new Row(due, flow, user.number(), 0, System.nanoTime() - due, "error"));
            return;
        }
        HttpRequest request = HttpRequest.newBuilder(URI.create(base + "/api/pay"))
                .timeout(Duration.ofSeconds(REQUEST_TIMEOUT_S)).header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + user.token())
                .POST(HttpRequest.BodyPublishers.ofString(Json.write(body))).build();
        user.client().sendAsync(request, HttpResponse.BodyHandlers.ofString()).whenComplete((r, failure) -> {
            long latency = System.nanoTime() - due; // taken before any checking of the answer
            inFlight.decrementAndGet();
            int status = failure == null ? r.statusCode() : 0;
            rows.add(new Row(due, flow, user.number(), status, latency,
                    failure == null ? outcome(status, r.body(), receipt) : "error"));
        });
    }

    /** ok: committed (with a verified city receipt where one is due); pending: 202; rejected: 429 or 503. */
    private String outcome(int status, String body, boolean needsReceipt) {
        if (status == 429 || status == 503) {
            return "rejected";
        }
        if (status == 202) {
            return "pending";
        }
        if (status != 200) {
            return "error";
        }
        try {
            Map<String, Object> m = Json.parseObject(body);
            if (!"COMMITTED".equals(m.get("state"))) {
                return "error";
            }
            return !needsReceipt || Receipt.fromJson(Json.write(m.get("receipt"))).verify(receiptKey) ? "ok" : "error";
        } catch (RuntimeException e) {
            return "error";
        }
    }

    // ---- the flood ----

    private List<Thread> startFlood() throws IOException {
        List<Thread> threads = new ArrayList<>();
        if (o.flood() == 0) {
            return threads;
        }
        boolean bind = canBind(sourceAddress(o.floodSource(), 0));
        if (!bind) {
            log.println("load: cannot bind " + o.floodSource() + " here: the flood shares the users' source address");
        }
        InetSocketAddress bank = new InetSocketAddress(InetAddress.getByName(o.cfg().get("banking.host")),
                o.cfg().getInt("banking.port"));
        flooding = true;
        for (int i = 0; i < o.flood(); i++) {
            InetAddress from = bind ? sourceAddress(o.floodSource(), i % o.floodSources()) : null;
            int n = i;
            Thread t = new Thread(() -> flood(bank, from, n), "load-flood-" + i);
            t.setDaemon(true);
            t.start();
            threads.add(t);
        }
        return threads;
    }

    /** One attacker connection: request, read the answer, repeat; reconnect whenever the server hangs up. */
    private void flood(InetSocketAddress bank, InetAddress from, int n) {
        String host = bank.getHostString() + ":" + bank.getPort();
        byte[] read = ("GET /api/balance HTTP/1.1\r\nHost: " + host + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
        String json = "{\"user\":\"flood" + n + "\",\"password\":\"not-a-password\"}";
        byte[] login = ("POST /api/login HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\n"
                + "Content-Length: " + json.length() + "\r\n\r\n" + json).getBytes(StandardCharsets.US_ASCII);
        byte[] buf = new byte[4096];
        for (long i = n; flooding;) {
            try (Socket raw = new Socket()) {
                if (from != null) {
                    raw.bind(new InetSocketAddress(from, 0));
                }
                raw.connect(bank, REQUEST_TIMEOUT_S * 1000);
                raw.setSoTimeout(REQUEST_TIMEOUT_S * 1000);
                SSLSocket s = (SSLSocket) tls.getSocketFactory().createSocket(raw, bank.getHostString(),
                        bank.getPort(), true);
                s.setSSLParameters(TlsContexts.restrict(s.getSSLParameters()));
                OutputStream out = s.getOutputStream();
                InputStream in = s.getInputStream();
                for (boolean open = true; open && flooding; i++) {
                    out.write(i % 10 == 9 ? login : read);
                    out.flush();
                    open = readAnswer(in, buf);
                }
            } catch (IOException | RuntimeException e) {
                if (flooding) {
                    floodStatuses.computeIfAbsent("io", k -> new LongAdder()).increment();
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5)); // refused or reset: do not spin
                }
            }
        }
    }

    /** Reads one HTTP answer, counts its status and returns false if the server will close the connection. */
    private boolean readAnswer(InputStream in, byte[] buf) throws IOException {
        int len = 0;
        int headEnd = -1;
        while (headEnd < 0) {
            int n = in.read(buf, len, buf.length - len);
            if (n < 0 || len + n == buf.length) {
                throw new IOException("no complete answer");
            }
            len += n;
            headEnd = new String(buf, 0, len, StandardCharsets.ISO_8859_1).indexOf("\r\n\r\n");
        }
        String head = new String(buf, 0, headEnd, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
        int at = head.indexOf("content-length:");
        int bodyLength = at < 0 ? 0 : Integer.parseInt(head.substring(at + 15, (head + "\r\n").indexOf("\r\n", at)).trim());
        for (int have = len - headEnd - 4; have < bodyLength;) {
            int n = in.read(buf, 0, Math.min(buf.length, bodyLength - have));
            if (n < 0) {
                throw new IOException("answer cut short");
            }
            have += n;
        }
        floodStatuses.computeIfAbsent(head.substring(9, 12), k -> new LongAdder()).increment();
        return !head.contains("connection: close");
    }

    // ---- figures ----

    private Summary summarise(List<Row> all, long measureFrom, long floodNanos) {
        Map<String, List<Row>> byFlow = new LinkedHashMap<>();
        byFlow.put("all", new ArrayList<>());
        FLOWS.forEach(f -> byFlow.put(f, new ArrayList<>()));
        for (Row r : all) {
            if (r.dueNanos() >= measureFrom) {
                byFlow.get("all").add(r);
                byFlow.get(r.flow()).add(r);
            }
        }
        Map<String, FlowStats> flows = new LinkedHashMap<>();
        byFlow.forEach((flow, list) -> {
            if (!list.isEmpty()) {
                long[] ok = list.stream().filter(r -> r.outcome().equals("ok")).mapToLong(Row::latencyNanos)
                        .sorted().toArray();
                flows.put(flow, new FlowStats(list.size(), ok.length, percentile(ok, 50), percentile(ok, 95),
                        percentile(ok, 99)));
            }
        });
        List<Row> measured = byFlow.get("all");
        double sent = Math.max(1, measured.size());
        long ok = measured.stream().filter(r -> r.outcome().equals("ok")).count();
        long r429 = measured.stream().filter(r -> r.status() == 429).count();
        long r503 = measured.stream().filter(r -> r.status() == 503).count();
        long pending = measured.stream().filter(r -> r.outcome().equals("pending")).count();
        Map<String, Long> statuses = new TreeMap<>();
        floodStatuses.forEach((status, n) -> statuses.put(status, n.sum()));
        long floodSent = statuses.values().stream().mapToLong(Long::longValue).sum();
        long refused = statuses.getOrDefault("429", 0L) + statuses.getOrDefault("503", 0L)
                + statuses.getOrDefault("io", 0L);
        return new Summary(flows, measured.size() / (double) o.seconds(), ok / (double) o.seconds(),
                1 - ok / sent, (r429 + r503) / sent, r429 / sent, r503 / sent, pending / sent, floodSent,
                floodSent / (floodNanos / 1e9), floodSent == 0 ? Double.NaN : 1 - refused / (double) floodSent,
                statuses);
    }

    /** Nearest-rank percentile of sorted nanosecond samples, in milliseconds; NaN without samples. */
    static double percentile(long[] sorted, int p) {
        if (sorted.length == 0) {
            return Double.NaN;
        }
        int rank = (int) Math.ceil(p / 100.0 * sorted.length);
        return sorted[Math.max(0, rank - 1)] / 1e6;
    }

    private void writeRows(List<Row> all, long measureFrom) throws IOException {
        if (o.out().toAbsolutePath().getParent() != null) {
            Files.createDirectories(o.out().toAbsolutePath().getParent());
        }
        try (BufferedWriter w = Files.newBufferedWriter(o.out())) {
            w.write("t_ms,flow,user,status,latency_us,outcome\n");
            for (Row r : all) {
                w.write((r.dueNanos() - measureFrom) / 1_000_000 + "," + r.flow() + "," + r.user() + "," + r.status()
                        + "," + r.latencyNanos() / 1000 + "," + r.outcome() + "\n");
            }
        }
    }

    private void print(Summary s) {
        log.println("flow      sent      ok   p50 ms   p95 ms   p99 ms");
        s.flows().forEach((flow, f) -> log.printf(Locale.ROOT, "%-8s %5d %7d %8.2f %8.2f %8.2f%n", flow, f.sent(),
                f.ok(), f.p50Ms(), f.p95Ms(), f.p99Ms()));
        log.printf(Locale.ROOT, "offered %.1f req/s, successful %.1f req/s, errors %.2f%%, legitimate requests "
                + "refused %.2f%% (429: %.2f%%, 503: %.2f%%), pending %.2f%%%n", s.offeredRps(), s.okRps(),
                100 * s.errorShare(), 100 * s.rejectedShare(), 100 * s.share429(), 100 * s.share503(),
                100 * s.pendingShare());
        if (s.floodSent() > 0) {
            log.printf(Locale.ROOT, "flood: %d requests (%.0f/s), %.2f%% got past 429/503, by answer %s%n",
                    s.floodSent(), s.floodRps(), 100 * s.floodPassShare(), s.floodStatuses());
        }
    }

    // ---- small helpers ----

    private static void sleepUntil(long nanoTime) {
        for (long left = nanoTime - System.nanoTime(); left > 0; left = nanoTime - System.nanoTime()) {
            LockSupport.parkNanos(left);
        }
    }

    /**
     * The {@code index}-th source address of a range given as {@code ADDR} or
     * {@code ADDR/LEN}: ADDR plus index. Only IPv4 literals are accepted (no
     * name is ever resolved). Throws IllegalArgumentException for anything
     * else, and when the address would leave the last octet's host range or,
     * with a prefix length, the network of ADDR.
     */
    static InetAddress sourceAddress(String spec, int index) {
        String[] parts = spec.trim().split("/");
        String[] octets = parts[0].split("\\.");
        if (parts.length > 2 || octets.length != 4 || index < 0) {
            throw new IllegalArgumentException("not an IPv4 address or address/length: " + spec);
        }
        long first = 0;
        for (String octet : octets) {
            if (!octet.matches("[0-9]{1,3}") || Integer.parseInt(octet) > 255) {
                throw new IllegalArgumentException("not an IPv4 address or address/length: " + spec);
            }
            first = first << 8 | Integer.parseInt(octet);
        }
        long address = first + index;
        int length = 24; // without a length the range may not leave ADDR's /24
        if (parts.length == 2) {
            if (!parts[1].matches("[0-9]{1,2}") || Integer.parseInt(parts[1]) > 32) {
                throw new IllegalArgumentException("bad prefix length: " + spec);
            }
            length = Integer.parseInt(parts[1]);
        }
        long mask = length == 0 ? 0 : 0xFFFFFFFFL << (32 - length) & 0xFFFFFFFFL;
        long broadcast = (first & mask) | (~mask & 0xFFFFFFFFL);
        if ((address & mask) != (first & mask) || (length < 31 && address >= broadcast)) {
            throw new IllegalArgumentException("source " + index + " after " + parts[0] + " lies outside "
                    + (parts.length == 2 ? spec : "its /24"));
        }
        try {
            return InetAddress.getByAddress(new byte[] {(byte) (address >>> 24), (byte) (address >>> 16),
                (byte) (address >>> 8), (byte) address});
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException(e); // cannot happen: the array has four bytes
        }
    }

    /** True if this host lets a socket use the given address (Linux does for all of 127/8). */
    private static boolean canBind(InetAddress address) {
        try (ServerSocket s = new ServerSocket()) {
            s.bind(new InetSocketAddress(address, 0));
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private static java.util.concurrent.ThreadFactory daemon(String name) {
        return r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(true);
            return t;
        };
    }
}
