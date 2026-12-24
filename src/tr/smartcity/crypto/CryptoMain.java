package tr.smartcity.crypto;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import javax.net.ssl.SSLContext;
import tr.smartcity.common.Config;
import tr.smartcity.common.Json;
import tr.smartcity.common.JsonException;
import tr.smartcity.common.LineHandler;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.crypto.CryptoPaymentProvider.Quote;
import tr.smartcity.crypto.CryptoPaymentProvider.Settlement;
import tr.smartcity.monitoring.MetricEmitter;

/**
 * The crypto sandbox process. It hosts the untrusted provider behind the
 * adapter and serves QUOTE and SETTLE (and the keep-warm PING, which it
 * answers itself) as single-line JSON over TLS to the one client it accepts,
 * the bank. It owns TLS material only: no command key, no
 * capability token, and no code path to the city.
 *
 * <p>If {@code monitor.host} is configured it reports to the monitor with
 * the key in {@code <runDir>/crypto/metrics.key}: the counters
 * {@code crypto.quote}, {@code crypto.settle}, {@code crypto.error} and
 * {@code crypto.bad_request}, and the alerts {@code crypto.alert.provider}
 * (a provider failure, coalesced) and {@code crypto.alert.fault} (the test
 * hook was used). Every name starts with {@code crypto.}: the monitor accepts
 * nothing else from this process and shows all of it as untrusted.
 */
public final class CryptoMain {
    /** Reply to a connection that found the queue full. */
    public static final String BUSY_REPLY = "{\"ok\":false,\"error\":\"BUSY\"}";
    /** The only client certificate CN that is served. */
    public static final String ALLOWED_CN = "banking";
    private static final int WORKERS = 2;
    private static final int QUEUE = 8;

    /** Everything read from the configuration; the key names live only here. */
    private record Settings(String host, int port, Path dir, boolean testFaults) {
        static Settings from(Config cfg) {
            return new Settings(cfg.get("crypto.host"), cfg.getInt("crypto.port"),
                    Path.of(cfg.get("runDir"), "crypto"),
                    // Anything but the exact word "true" leaves the test hook off.
                    cfg.get("crypto.testFaults", "false").equals("true"));
        }
    }

    private final LineServer server;
    private final MetricEmitter metrics;

    /**
     * Builds the sandbox from a configuration (keys crypto.host,
     * crypto.port, runDir, optional crypto.testFaults). TLS files are read from
     * {@code <runDir>/crypto}: tls.p12, trust.p12 and tls.pass, the password of both.
     */
    public CryptoMain(Config cfg) throws IOException, GeneralSecurityException {
        Settings s = Settings.from(cfg);
        char[] pw = Files.readString(s.dir().resolve("tls.pass"), StandardCharsets.UTF_8).strip().toCharArray();
        SSLContext ctx = TlsContexts.server(s.dir().resolve("tls.p12"), pw, s.dir().resolve("trust.p12"), pw);
        metrics = MetricEmitter.forService(cfg, "crypto", s.dir().resolve("metrics.key"));
        SimulatedCryptoApi api = new SimulatedCryptoApi(System::currentTimeMillis);
        CryptoPaymentProvider provider = new CryptoGatewayAdapter(api, System::currentTimeMillis);
        server = new LineServer("crypto", ctx, new InetSocketAddress(InetAddress.getByName(s.host()), s.port()),
                true, Set.of(ALLOWED_CN), WORKERS, QUEUE, BUSY_REPLY,
                handler(provider, s.testFaults() ? api : null, metrics));
    }

    /** Starts listening. */
    public void start() throws IOException {
        server.start();
    }

    /** Stops listening, closes every connection and sends a last metrics report. */
    public void stop() {
        server.stop();
        metrics.close();
    }

    /** The port actually bound (useful when configured with port 0). */
    public int port() {
        return server.port();
    }

    /**
     * The wire protocol as a handler, so tests can serve it in-process.
     * Requests: {@code {op:"QUOTE",asset,fiatMinor}}, {@code {op:"SETTLE",quoteId,txRef}}
     * and {@code {op:"PING"}}, which is answered {@code {ok:true}} without calling the provider.
     * A failure is always {@code {ok:false,error:CODE}} with a short fixed code,
     * never exception text. With a non-null faultTarget (test deployments only)
     * {@code {op:"FAULT",mode}} switches that provider's fault mode.
     */
    public static LineHandler handler(CryptoPaymentProvider provider, SimulatedCryptoApi faultTarget) {
        return handler(provider, faultTarget, null);
    }

    /** As above, reporting counts and provider failures through {@code metrics} (null: no reporting). */
    public static LineHandler handler(CryptoPaymentProvider provider, SimulatedCryptoApi faultTarget,
            MetricEmitter metrics) {
        return (line, peer) -> {
            try {
                return Json.write(dispatch(Json.parseObject(line), provider, faultTarget, metrics));
            } catch (CryptoException e) {
                return failure(metrics, e.code().name());
            } catch (JsonException | IllegalArgumentException e) {
                count(metrics, "crypto.bad_request");
                return error("BAD_REQUEST");
            } catch (RuntimeException e) {
                return failure(metrics, "INTERNAL");
            }
        };
    }

    /** Counts a provider failure, raises the (coalesced) alert for it and returns the error reply. */
    private static String failure(MetricEmitter metrics, String code) {
        if (metrics != null) {
            metrics.count("crypto.error");
            metrics.alertCoalesced("crypto.alert.provider", "provider call failed: " + code);
        }
        return error(code);
    }

    private static Map<String, Object> dispatch(Map<String, Object> req, CryptoPaymentProvider provider,
            SimulatedCryptoApi faultTarget, MetricEmitter metrics) {
        Map<String, Object> reply = new LinkedHashMap<>();
        reply.put("ok", true);
        switch (Json.getString(req, "op")) {
            case "QUOTE" -> {
                Json.requireKeys(req, "op", "asset", "fiatMinor");
                Quote q = provider.quote(Json.getString(req, "asset"), Json.getLong(req, "fiatMinor"));
                reply.put("quoteId", q.quoteId());
                reply.put("asset", q.asset());
                reply.put("assetUnits", q.assetUnits());
                reply.put("expiresTs", q.expiresTs());
                count(metrics, "crypto.quote");
            }
            case "SETTLE" -> {
                Json.requireKeys(req, "op", "quoteId", "txRef");
                Settlement s = provider.settle(Json.getString(req, "quoteId"), Json.getString(req, "txRef"));
                reply.put("quoteId", s.quoteId());
                reply.put("confirmed", s.confirmed());
                count(metrics, "crypto.settle");
            }
            case "PING" -> {
                // The bank's keep-warm line: answered here, never passed to the provider.
                Json.requireKeys(req, "op");
            }
            case "FAULT" -> {
                if (faultTarget == null) {
                    throw new IllegalArgumentException("unknown op"); // the hook does not exist here
                }
                Json.requireKeys(req, "op", "mode");
                faultTarget.setFault(SimulatedCryptoApi.Fault.valueOf(Json.getString(req, "mode")));
                if (metrics != null) {
                    metrics.alert("crypto.alert.fault", "test hook set fault mode " + Json.getString(req, "mode"));
                }
            }
            default -> throw new IllegalArgumentException("unknown op");
        }
        return reply;
    }

    private static void count(MetricEmitter metrics, String name) {
        if (metrics != null) {
            metrics.count(name);
        }
    }

    private static String error(String code) {
        return "{\"ok\":false,\"error\":\"" + code + "\"}";
    }

    /** Entry point: {@code CryptoMain <config.properties>}. Runs until the process is killed. */
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: CryptoMain <config.properties>");
            System.exit(2);
        }
        CryptoMain main = new CryptoMain(Config.load(Path.of(args[0])));
        main.start();
        System.out.println("crypto sandbox listening on port " + main.port());
        new CountDownLatch(1).await(); // the server threads are daemons
    }
}
