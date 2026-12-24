package tr.smartcity.crypto;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import tr.smartcity.common.Config;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.LineHandler;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.crypto.CryptoException.Code;
import tr.smartcity.crypto.CryptoPaymentProvider.Quote;
import tr.smartcity.crypto.CryptoPaymentProvider.Settlement;
import tr.smartcity.crypto.SimulatedCryptoApi.Fault;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;
import tr.smartcity.testkit.TestPki;

/**
 * Failure behaviour of the crypto link, against an in-process sandbox over real
 * TLS: provider faults, a misbehaving sandbox, the circuit breaker, client
 * certificate checks, and a source scan proving the package's isolation.
 */
public final class CryptoFailureTest implements Suite {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
    /** A failed call must return within this long (the client timeout is 100 ms). */
    private static final long BUDGET_MS = 150;
    private static final String ID = "0123456789abcdef0123456789abcdef";
    private static final String REF = "TXREF00000001";

    private SSLContext serverCtx;
    private SSLContext bankingCtx;
    private SSLContext intruderCtx;

    /** An in-process sandbox: simulated provider, adapter, wire handler, TLS listener. */
    private final class Sandbox implements AutoCloseable {
        final SimulatedCryptoApi api = new SimulatedCryptoApi(System::currentTimeMillis);
        final AtomicInteger calls = new AtomicInteger();
        final LineServer server;

        Sandbox() throws IOException {
            this(null);
        }

        /** With a non-null handler the sandbox plays a compromised process sending that reply. */
        Sandbox(LineHandler compromised) throws IOException {
            LineHandler real = CryptoMain.handler(new CryptoGatewayAdapter(api, System::currentTimeMillis), api);
            LineHandler counted = (line, peer) -> {
                calls.incrementAndGet();
                return (compromised != null ? compromised : real).handle(line, peer);
            };
            server = new LineServer("crypto-test", serverCtx, new InetSocketAddress(LOOPBACK, 0), true,
                    Set.of("banking"), 2, 8, CryptoMain.BUSY_REPLY, counted);
            server.start();
            // First handshakes in a fresh JVM are slow; pay for them outside the 100 ms budget.
            try (LineClient warm = new LineClient(bankingCtx, null, addr(), 3000)) {
                warm.request("{}");
            } catch (IOException e) {
                // A sandbox playing dead is still warmed up by the handshake.
            }
            calls.set(0);
        }

        InetSocketAddress addr() {
            return new InetSocketAddress(LOOPBACK, server.port());
        }

        CryptoClient client(SSLContext ctx, LongSupplier clockMs) {
            return new CryptoClient(new LineClient(ctx, null, addr(), CryptoClient.TIMEOUT_MS), clockMs);
        }

        CryptoClient client() {
            return client(bankingCtx, System::currentTimeMillis);
        }

        /** A banking client whose connection is already up (see {@link #connected}). */
        CryptoClient connected(LongSupplier clockMs) {
            return CryptoFailureTest.connected(() -> client(bankingCtx, clockMs), c -> c.quote("BTC", 5_000_000));
        }

        CryptoClient connected() {
            return connected(System::currentTimeMillis);
        }

        @Override
        public void close() {
            server.stop();
        }
    }

    @Override
    public void run(T t) throws Exception {
        TestPki pki = TestPki.shared();
        char[] pw = pki.password();
        serverCtx = TlsContexts.server(pki.serverStore(), pw, pki.trustStore(), pw);
        bankingCtx = TlsContexts.client(pki.clientStore("banking"), pw, pki.trustStore(), pw);
        intruderCtx = TlsContexts.client(pki.clientStore("intruder"), pw, pki.trustStore(), pw);

        t.test("fault OK: quote and settle succeed over TLS", () -> {
            try (Sandbox sb = new Sandbox(); CryptoClient c = sb.connected()) {
                sb.calls.set(0);
                Quote q = c.quote("ETH", 1_200_000);
                T.eq("ETH", q.asset());
                T.eq(100_000_000L, q.assetUnits()); // 12 000.00 fiat = 0.1 ETH = 1e8 gwei
                T.eq(true, c.settle(q.quoteId(), REF).confirmed());
            }
        });

        t.test("keep-warm: after an idle spell a call reuses the connection instead of a new TLS handshake", () -> {
            try (Sandbox sb = new Sandbox()) {
                LineClient coldLine = new LineClient(bankingCtx, null, sb.addr(), CryptoClient.TIMEOUT_MS);
                LineClient warmLine = new LineClient(bankingCtx, null, sb.addr(), CryptoClient.TIMEOUT_MS);
                try (CryptoClient cold = new CryptoClient(coldLine, System::currentTimeMillis);
                        CryptoClient warm = new CryptoClient(warmLine, System::currentTimeMillis)) {
                    firstQuote(cold);
                    firstQuote(warm);
                    int coldBefore = coldLine.connects();
                    int warmBefore = warmLine.connects();
                    int linesBefore = sb.calls.get();
                    warm.keepWarm(CryptoClient.KEEP_WARM_MS);
                    Thread.sleep(LineClient.IDLE_RECONNECT_MS + 800); // the idle gap

                    T.eq(warmBefore, warmLine.connects());
                    T.check(sb.calls.get() - linesBefore >= 2, "the idle link was not pinged");
                    T.eq("BTC", warm.quote("BTC", 5_000_000).asset());
                    T.eq(warmBefore, warmLine.connects()); // no handshake inside the 100 ms deadline

                    // The control: without keep-warm the same call has to connect again first,
                    // which is what made the first payment after a quiet spell time out.
                    try {
                        cold.quote("BTC", 5_000_000);
                    } catch (CryptoException e) {
                        T.eq(Code.TIMEOUT, e.code()); // a slow machine shows the very failure
                    }
                    T.eq(coldBefore + 1, coldLine.connects());
                }
            }
        });

        t.test("keep-warm: the sandbox answers PING itself, without calling the provider", () -> {
            CryptoPaymentProvider untouched = new CryptoPaymentProvider() {
                @Override
                public Quote quote(String asset, long fiatMinor) {
                    throw new AssertionError("PING reached the provider");
                }

                @Override
                public Settlement settle(String quoteId, String txRef) {
                    throw new AssertionError("PING reached the provider");
                }
            };
            LineHandler h = CryptoMain.handler(untouched, null);
            T.eq("{\"ok\":true}", h.handle("{\"op\":\"PING\"}", null));
            T.eq("{\"ok\":false,\"error\":\"BAD_REQUEST\"}", h.handle("{\"op\":\"PING\",\"x\":1}", null));
        });

        t.test("keep-warm: pings to a dead sandbox do not open the breaker and stop with close()", () -> {
            Sandbox sb = new Sandbox();
            InetSocketAddress gone = sb.addr();
            sb.close();
            LineClient line = new LineClient(bankingCtx, null, gone, CryptoClient.TIMEOUT_MS);
            CryptoClient c = new CryptoClient(line, System::currentTimeMillis);
            try {
                c.keepWarm(50);
                Thread.sleep(600); // about ten failed pings, twice the breaker threshold
                CryptoException e = T.throwsEx(CryptoException.class, () -> c.quote("BTC", 5_000_000));
                T.check(e.code() != Code.OPEN, "failed pings opened the breaker");
            } finally {
                c.close();
            }
            T.throwsEx(IllegalArgumentException.class, () -> c.keepWarm(0));
            c.keepWarm(50); // after close: ignored
        });

        t.test("fault GARBAGE: contained by the adapter, client sees REMOTE_ERROR quickly", () -> {
            faultGives(Fault.GARBAGE, Code.REMOTE_ERROR, "BAD_REPLY");
        });

        t.test("fault OVERSIZE: contained by the adapter, client sees REMOTE_ERROR quickly", () -> {
            faultGives(Fault.OVERSIZE, Code.REMOTE_ERROR, "BAD_REPLY");
        });

        t.test("fault ERROR: client sees REMOTE_ERROR quickly", () -> {
            faultGives(Fault.ERROR, Code.REMOTE_ERROR, "REMOTE_ERROR");
        });

        t.test("fault HANG: client gives up with TIMEOUT after 100 ms", () -> {
            faultGives(Fault.HANG, Code.TIMEOUT, null);
        });

        t.test("a compromised sandbox cannot get a bad reply past the client (BAD_REPLY)", () -> {
            long exp = System.currentTimeMillis() + 30_000;
            String good = "{\"ok\":true,\"quoteId\":\"" + ID + "\",\"asset\":\"BTC\",\"assetUnits\":5,\"expiresTs\":" + exp + "}";
            List<String> bad = List.of(
                    "garbage", "", "[]", "null", "{}", "{\"ok\":\"true\"}", "{\"ok\":1}",
                    good.replace("\"BTC\"", "\"ETH\""),                       // not the asset asked for
                    good.replace("\"BTC\"", "\"BTC'--\""),
                    good.replace(ID, "XYZ"),
                    good.replace(ID, ID + "\\u0000"),
                    good.replace(":5,", ":0,"),
                    good.replace(":5,", ":-5,"),
                    good.replace(":5,", ":5.5,"),
                    good.replace(":5,", ":\"5\","),
                    good.replace(":5,", ":99999999999999999999,"),
                    good.replace(Long.toString(exp), "1"),                    // long expired
                    good.replace(Long.toString(exp), Long.toString(exp + 3_600_000)),
                    good.replace("}", ",\"extra\":1}"),
                    good.replace(",\"asset\":\"BTC\"", ""),
                    "{\"ok\":true}",
                    "{\"ok\":false}", "{\"ok\":false,\"error\":7}",
                    "{\"ok\":false,\"error\":\"java.lang.NullPointerException: at x.y\"}",
                    "{\"ok\":true,\"pad\":\"" + "x".repeat(1000) + "\"}",     // over the 512 cap
                    "x".repeat(4000));
            // The sandbox alternates a bad reply with a good one, so one client can
            // run every case without tripping its breaker, and each case also shows
            // that the link is still usable after a rejected reply.
            badThenGood(bad, good, c -> c.quote("BTC", 5_000_000));
            // The same checks guard SETTLE: wrong quote id, wrong type, missing field.
            List<String> badSettle = List.of(
                    "{\"ok\":true,\"quoteId\":\"" + "f".repeat(32) + "\",\"confirmed\":true}",
                    "{\"ok\":true,\"quoteId\":\"" + ID + "\",\"confirmed\":\"yes\"}",
                    "{\"ok\":true,\"quoteId\":\"" + ID + "\"}", good);
            badThenGood(badSettle, "{\"ok\":true,\"quoteId\":\"" + ID + "\",\"confirmed\":true}", c -> c.settle(ID, REF));
        });

        t.test("a sandbox that closes the connection or is down gives UNAVAILABLE", () -> {
            Sandbox sb = new Sandbox((line, peer) -> null);
            try (CryptoClient c = sb.client()) {
                refused(sb::client);
                sb.close();
                long start = System.nanoTime();
                expect(Code.UNAVAILABLE, () -> c.quote("BTC", 5_000_000));
                within(start, "refused connection");
            } finally {
                sb.close();
            }
        });

        t.test("invalid arguments fail locally as BAD_REQUEST and do not count against the breaker", () -> {
            try (Sandbox sb = new Sandbox(); CryptoClient c = sb.connected()) {
                sb.calls.set(0);
                for (int i = 0; i < 10; i++) {
                    expect(Code.BAD_REQUEST, () -> c.quote("DOGE", 100));
                    expect(Code.BAD_REQUEST, () -> c.settle(ID, "bad ref"));
                }
                T.eq(0, sb.calls.get());
                T.eq("BTC", c.quote("BTC", 5_000_000).asset());
            }
        });

        t.test("breaker: opens after 5 failures, rejects fast, half-opens after 10 s, closes on success", () -> {
            // A clock that only moves when the test says so.
            long t0 = System.currentTimeMillis();
            AtomicLong clock = new AtomicLong(t0);
            try (Sandbox sb = new Sandbox(); CryptoClient c = sb.connected(clock::get)) {
                sb.calls.set(0);
                sb.api.setFault(Fault.ERROR);
                // Four failures, one success, four failures: only consecutive failures count.
                for (int round = 0; round < 2; round++) {
                    for (int i = 0; i < 4; i++) {
                        expect(Code.REMOTE_ERROR, () -> c.quote("BTC", 5_000_000));
                    }
                    if (round == 0) {
                        sb.api.setFault(Fault.OK);
                        c.quote("BTC", 5_000_000);
                        sb.api.setFault(Fault.ERROR);
                    }
                }
                expect(Code.REMOTE_ERROR, () -> c.quote("BTC", 5_000_000)); // fifth in a row: opens
                int reached = sb.calls.get();

                long start = System.nanoTime();
                for (int i = 0; i < 100; i++) {
                    expect(Code.OPEN, () -> c.quote("BTC", 5_000_000));
                    expect(Code.OPEN, () -> c.settle(ID, REF));
                }
                T.check((System.nanoTime() - start) / 1_000_000 < 50, "open breaker must reject without I/O");
                T.eq(reached, sb.calls.get());

                clock.set(t0 + 9_999);
                expect(Code.OPEN, () -> c.quote("BTC", 5_000_000));
                T.eq(reached, sb.calls.get());

                // Half-open: one trial goes through; it fails, so the breaker opens for another 10 s.
                clock.set(t0 + 10_000);
                expect(Code.REMOTE_ERROR, () -> c.quote("BTC", 5_000_000));
                T.eq(reached + 1, sb.calls.get());
                expect(Code.OPEN, () -> c.quote("BTC", 5_000_000));
                clock.set(t0 + 19_999);
                expect(Code.OPEN, () -> c.quote("BTC", 5_000_000));
                T.eq(reached + 1, sb.calls.get());

                // Half-open again: the trial succeeds and closes the breaker.
                clock.set(t0 + 20_000);
                sb.api.setFault(Fault.OK);
                Quote q = c.quote("BTC", 5_000_000);
                T.eq(true, c.settle(q.quoteId(), REF).confirmed());

                // Closed means a full five failures are needed to open it again.
                sb.api.setFault(Fault.ERROR);
                for (int i = 0; i < 5; i++) {
                    expect(Code.REMOTE_ERROR, () -> c.quote("BTC", 5_000_000));
                }
                expect(Code.OPEN, () -> c.quote("BTC", 5_000_000));
            }
        });

        t.test("breaker: timeouts open it too, so a hung sandbox stops costing 100 ms per call", () -> {
            try (Sandbox sb = new Sandbox(); CryptoClient c = sb.connected()) {
                sb.api.setFault(Fault.HANG);
                for (int i = 0; i < 5; i++) {
                    expect(Code.TIMEOUT, () -> c.quote("BTC", 5_000_000));
                }
                long start = System.nanoTime();
                expect(Code.OPEN, () -> c.quote("BTC", 5_000_000));
                T.check((System.nanoTime() - start) / 1_000_000 < 20, "open breaker must not wait");
            }
        });

        t.test("a client certificate with a CN other than banking is refused", () -> {
            try (Sandbox sb = new Sandbox()) {
                refused(() -> sb.client(intruderCtx, System::currentTimeMillis));
                T.eq(0, sb.calls.get());
            }
        });

        t.test("wire protocol: errors are short codes, FAULT exists only when enabled", () -> {
            SimulatedCryptoApi api = new SimulatedCryptoApi(System::currentTimeMillis);
            CryptoGatewayAdapter adapter = new CryptoGatewayAdapter(api, System::currentTimeMillis);
            LineHandler locked = CryptoMain.handler(adapter, null);
            LineHandler testing = CryptoMain.handler(adapter, api);
            Pattern code = Pattern.compile("\\{\"ok\":false,\"error\":\"[A-Z_]{1,32}\"}");
            for (String badLine : List.of("", "not json", "[]", "{}", "{\"op\":\"NOPE\"}", "{\"op\":7}",
                    "{\"op\":\"QUOTE\"}", "{\"op\":\"QUOTE\",\"asset\":\"BTC\",\"fiatMinor\":\"1\"}",
                    "{\"op\":\"QUOTE\",\"asset\":\"BTC\",\"fiatMinor\":5000000,\"extra\":1}",
                    "{\"op\":\"QUOTE\",\"asset\":\"<script>\",\"fiatMinor\":5000000}",
                    "{\"op\":\"SETTLE\",\"quoteId\":\"" + ID + "\",\"txRef\":\"'; DROP TABLE x;--\"}",
                    "{\"op\":\"SETTLE\",\"quoteId\":\"" + ID + "\",\"txRef\":\"" + REF + "\"}", // unknown quote
                    "{\"op\":\"FAULT\",\"mode\":\"HANG\"}")) {
                String reply = locked.handle(badLine, null);
                T.check(code.matcher(reply).matches(), "not a short error code: " + reply);
            }
            T.eq("{\"ok\":false,\"error\":\"BAD_REQUEST\"}", locked.handle("{\"op\":\"FAULT\",\"mode\":\"ERROR\"}", null));
            T.eq(Fault.OK, api.fault());
            T.eq("{\"ok\":false,\"error\":\"BAD_REQUEST\"}", testing.handle("{\"op\":\"FAULT\",\"mode\":\"nope\"}", null));
            T.eq("{\"ok\":true}", testing.handle("{\"op\":\"FAULT\",\"mode\":\"ERROR\"}", null));
            T.eq(Fault.ERROR, api.fault());
            T.eq("{\"ok\":false,\"error\":\"REMOTE_ERROR\"}",
                    testing.handle("{\"op\":\"QUOTE\",\"asset\":\"BTC\",\"fiatMinor\":5000000}", null));
            // A provider that throws something unexpected still yields only a code.
            LineHandler broken = CryptoMain.handler(new CryptoPaymentProvider() {
                @Override
                public Quote quote(String asset, long fiatMinor) {
                    throw new IllegalStateException("secret detail");
                }

                @Override
                public Settlement settle(String quoteId, String txRef) {
                    throw new IllegalStateException("secret detail");
                }
            }, null);
            T.eq("{\"ok\":false,\"error\":\"INTERNAL\"}",
                    broken.handle("{\"op\":\"QUOTE\",\"asset\":\"BTC\",\"fiatMinor\":5000000}", null));
        });

        t.test("crypto.allowedPeers: the right certificate from a wrong address is refused", () -> {
            Path run = Files.createTempDirectory("smartcity-crypto-peers");
            try {
                Path dir = Files.createDirectories(run.resolve("crypto"));
                Files.copy(pki.serverStore(), dir.resolve("tls.p12"));
                Files.copy(pki.trustStore(), dir.resolve("trust.p12"));
                Files.writeString(dir.resolve("tls.pass"), new String(pw) + "\n");
                // Only 127.0.10.1 (the bank's zone address) is listed; workers and queue come from the config too.
                CryptoMain sandbox = new CryptoMain(Config.of(Map.of("runDir", run.toString(),
                        "crypto.host", "127.0.0.1", "crypto.port", "0", "crypto.allowedPeers", "127.0.10.1",
                        "crypto.workers", "3", "crypto.queue", "4")));
                sandbox.start();
                try {
                    InetSocketAddress addr = new InetSocketAddress(LOOPBACK, sandbox.port());
                    InetSocketAddress stranger = new InetSocketAddress(InetAddress.getByName("127.0.10.9"), 0);
                    InetSocketAddress bank = new InetSocketAddress(InetAddress.getByName("127.0.10.1"), 0);
                    // Same banking certificate, so the CN check passes; only the address differs.
                    refused(() -> CryptoClient.connect(bankingCtx, stranger, addr));
                    refused(() -> CryptoClient.connect(bankingCtx, null, addr)); // 127.0.0.1 is not listed either
                    try (CryptoClient c = connected(() -> CryptoClient.connect(bankingCtx, bank, addr),
                            x -> x.quote("USDT", 400_000))) {
                        T.eq("USDT", c.quote("USDT", 400_000).asset());
                    }
                } finally {
                    sandbox.stop();
                }
                // The key is required: a sandbox that would serve any address does not start.
                T.throwsEx(IllegalArgumentException.class, () -> new CryptoMain(Config.of(Map.of(
                        "runDir", run.toString(), "crypto.host", "127.0.0.1", "crypto.port", "0"))));
            } finally {
                try (Stream<Path> s = Files.walk(run)) {
                    s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
                }
            }
        });

        t.test("crypto limits from the profile: breaker threshold and open time apply, the timeout can only be lowered",
                () -> {
            AtomicLong clock = new AtomicLong(1_000_000);
            Sandbox sb = new Sandbox();
            InetSocketAddress gone = sb.addr();
            sb.close(); // nothing listens there any more: every call fails fast
            CryptoClient.Limits limits = new CryptoClient.Limits(50, 2, 3000);
            try (CryptoClient c = new CryptoClient(new LineClient(bankingCtx, null, gone, limits.timeoutMs()),
                    clock::get, limits)) {
                T.check(T.throwsEx(CryptoException.class, () -> c.quote("BTC", 5_000_000)).code() != Code.OPEN, "1st");
                T.check(T.throwsEx(CryptoException.class, () -> c.quote("BTC", 5_000_000)).code() != Code.OPEN, "2nd");
                expect(Code.OPEN, () -> c.quote("BTC", 5_000_000)); // open after 2 failures, not the default 5
                clock.addAndGet(2999);
                expect(Code.OPEN, () -> c.quote("BTC", 5_000_000));
                clock.addAndGet(1); // 3 s, not the default 10 s: the trial call is let through (and fails)
                T.check(T.throwsEx(CryptoException.class, () -> c.quote("BTC", 5_000_000)).code() != Code.OPEN, "trial");
            }
            T.eq(new CryptoClient.Limits(100, 5, 10_000), CryptoClient.Limits.DEFAULT);
            T.throwsEx(IllegalArgumentException.class, () -> new CryptoClient.Limits(101, 5, 10_000));
            T.throwsEx(IllegalArgumentException.class, () -> new CryptoClient.Limits(0, 5, 10_000));
            T.throwsEx(IllegalArgumentException.class, () -> new CryptoClient.Limits(100, 0, 10_000));
            T.throwsEx(IllegalArgumentException.class, () -> new CryptoClient.Limits(100, 5, 0));
        });

        t.test("CryptoMain from a config: serves banking, refuses others, FAULT only with the test flag", () -> {
            Path run = Files.createTempDirectory("smartcity-crypto-run");
            try {
                Path dir = Files.createDirectories(run.resolve("crypto"));
                Files.copy(pki.serverStore(), dir.resolve("tls.p12"));
                Files.copy(pki.trustStore(), dir.resolve("trust.p12"));
                Files.writeString(dir.resolve("tls.pass"), new String(pw) + "\n");
                Map<String, String> base = Map.of("runDir", run.toString(),
                        "crypto.host", "127.0.0.1", "crypto.port", "0", "crypto.allowedPeers", "127.0.0.1");

                CryptoMain plain = new CryptoMain(Config.of(base));
                plain.start();
                try {
                    InetSocketAddress addr = new InetSocketAddress(LOOPBACK, plain.port());
                    // The intruder goes first: later clients keep both workers busy.
                    refused(() -> CryptoClient.connect(intruderCtx, null, addr));
                    try (LineClient raw = new LineClient(bankingCtx, null, addr, 3000);
                            CryptoClient c = connected(() -> CryptoClient.connect(bankingCtx, null, addr),
                                    x -> x.quote("USDT", 400_000))) {
                        T.eq("{\"ok\":false,\"error\":\"BAD_REQUEST\"}", raw.request("{\"op\":\"FAULT\",\"mode\":\"ERROR\"}"));
                        Quote q = c.quote("USDT", 400_000);
                        T.eq(100_000_000L, q.assetUnits());
                        T.eq(true, c.settle(q.quoteId(), REF).confirmed());
                    }
                } finally {
                    plain.stop();
                }

                Map<String, String> withFaults = new java.util.HashMap<>(base);
                withFaults.put("crypto.testFaults", "true");
                CryptoMain testing = new CryptoMain(Config.of(withFaults));
                testing.start();
                try {
                    InetSocketAddress addr = new InetSocketAddress(LOOPBACK, testing.port());
                    try (LineClient raw = new LineClient(bankingCtx, null, addr, 3000);
                            CryptoClient c = connected(() -> CryptoClient.connect(bankingCtx, null, addr),
                                    x -> x.quote("USDT", 400_000))) {
                        T.eq("{\"ok\":true}", raw.request("{\"op\":\"FAULT\",\"mode\":\"ERROR\"}"));
                        expect(Code.REMOTE_ERROR, () -> c.quote("USDT", 400_000));
                        T.eq("{\"ok\":true}", raw.request("{\"op\":\"FAULT\",\"mode\":\"OK\"}"));
                        T.eq("USDT", c.quote("USDT", 400_000).asset());
                    }
                } finally {
                    testing.stop();
                }
            } finally {
                try (Stream<Path> s = Files.walk(run)) {
                    s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
                }
            }
        });

        t.test("source scan: the crypto package cannot reach OT code, signing or private keys", () -> {
            // Built from pieces so this test file would pass its own scan.
            // The one class allowed from outside is the metrics emitter, which itself uses only common code.
            Pattern forbidden = Pattern.compile("tr\\.smartcity\\.(?!common\\b|crypto\\b|monitoring\\.MetricEmitter\\b)\\w+"
                    + "|\\bCrypto\\s*\\.|\\b(KeyRegistry|CapabilityToken|Envelope|Receipt)\\b"
                    + "|\\b(PrivateKey|KeyFactory|Signature|PKCS8EncodedKeySpec|KeyPairGenerator)\\b"
                    + "|\\b(ProcessBuilder|Runtime\\s*\\.\\s*getRuntime)\\b");
            Path root = Path.of("src", "tr", "smartcity", "crypto");
            List<Path> files;
            try (Stream<Path> s = Files.walk(root)) {
                files = s.filter(p -> p.toString().endsWith(".java")).sorted().toList();
            }
            T.check(files.size() >= 8, "expected the crypto sources under " + root.toAbsolutePath());
            for (Path file : files) {
                Matcher m = forbidden.matcher(Files.readString(file, StandardCharsets.UTF_8));
                if (m.find()) {
                    throw new AssertionError(file + " references " + m.group());
                }
            }
            // The scan itself must be able to find what it forbids.
            for (String hit : List.of("import tr.smartcity." + "city.CityController;", "tr.smartcity." + "gateway.X",
                    "tr.smartcity." + "audit.AuditLog", "tr.smartcity." + "monitoring.SecurityEventBus",
                    "Crypto" + ".sign(key, data)", "Crypto" + ".loadPrivate(p)",
                    "java.security." + "PrivateKey")) {
                T.check(forbidden.matcher(hit).find(), "scan misses: " + hit);
            }
            T.check(!forbidden.matcher("import tr.smartcity.common.Json; throw new CryptoException(c);").find(),
                    "scan must allow the shared transport classes");
        });
    }

    /**
     * Runs the call against a sandbox that answers bad[0], good, bad[1], good, ...
     * Each bad reply must be rejected and each good one accepted, on one connection.
     */
    private void badThenGood(List<String> bad, String good, Consumer<CryptoClient> call) throws Exception {
        AtomicInteger n = new AtomicInteger(-1); // negative: answer good until the link is up
        LineHandler handler = (line, peer) -> {
            int i = n.get() < 0 ? 1 : n.getAndIncrement();
            return i % 2 == 0 ? bad.get(i / 2) : good;
        };
        try (Sandbox sb = new Sandbox(handler); CryptoClient c = connected(sb::client, call)) {
            n.set(0);
            for (int i = 0; i < bad.size(); i++) {
                long start = System.nanoTime();
                CryptoException e = T.throwsEx(CryptoException.class, () -> call.accept(c));
                T.check(e.code() == Code.BAD_REPLY, "case " + i + " gave " + e.code());
                within(start, "case " + i);
                call.accept(c);
            }
        }
    }

    /**
     * Returns a client whose connection is up, proven by one successful probe
     * call. The 100 ms budget covers connect and TLS handshake too, which a busy
     * machine can exceed, so the set-up (and only the set-up) may be retried.
     */
    private static CryptoClient connected(Supplier<CryptoClient> factory, Consumer<CryptoClient> probe) {
        for (int attempt = 1;; attempt++) {
            CryptoClient c = factory.get();
            try {
                probe.accept(c);
                return c;
            } catch (CryptoException e) {
                c.close();
                T.check(attempt < 20, "link never came up: " + e.getMessage());
            }
        }
    }

    /** One successful quote, retried while the first handshake of the connection runs into the timeout. */
    private static void firstQuote(CryptoClient c) {
        for (int attempt = 1;; attempt++) {
            try {
                c.quote("BTC", 5_000_000);
                return;
            } catch (CryptoException e) {
                T.check(attempt < 20, "link never came up: " + e.getMessage());
            }
        }
    }

    /**
     * Checks that the sandbox drops this client: no call ever succeeds, and the
     * failure is UNAVAILABLE (retried if a slow handshake ran into the timeout first).
     */
    private static void refused(Supplier<CryptoClient> factory) {
        for (int attempt = 1;; attempt++) {
            try (CryptoClient c = factory.get()) {
                CryptoException e = T.throwsEx(CryptoException.class, () -> c.quote("BTC", 5_000_000));
                if (e.code() == Code.UNAVAILABLE) {
                    return;
                }
                T.check(e.code() == Code.TIMEOUT && attempt < 20, "expected UNAVAILABLE: " + e.getMessage());
            }
        }
    }

    /** Sets a provider fault mid-session and checks the code, the wire error and the time taken. */
    private void faultGives(Fault fault, Code expected, String wireError) throws Exception {
        try (Sandbox sb = new Sandbox(); CryptoClient c = sb.connected()) { // link is up before the fault starts
            Quote q = c.quote("BTC", 5_000_000);
            sb.api.setFault(fault);
            long start = System.nanoTime();
            CryptoException e = expect(expected, () -> c.quote("BTC", 5_000_000));
            within(start, "quote under " + fault);
            if (wireError != null) {
                T.check(e.getMessage().contains(wireError), "expected wire error " + wireError + ": " + e.getMessage());
            }
            start = System.nanoTime();
            expect(expected, () -> c.settle(q.quoteId(), REF));
            within(start, "settle under " + fault);
        }
    }

    private static void within(long startNanos, String what) {
        long ms = (System.nanoTime() - startNanos) / 1_000_000;
        T.check(ms <= BUDGET_MS, what + " took " + ms + " ms, budget " + BUDGET_MS);
    }

    private static CryptoException expect(Code code, T.ThrowingRunnable body) {
        CryptoException e = T.throwsEx(CryptoException.class, body);
        T.eq(code, e.code());
        return e;
    }
}
