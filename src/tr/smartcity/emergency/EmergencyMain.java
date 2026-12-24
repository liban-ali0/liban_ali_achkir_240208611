package tr.smartcity.emergency;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;

import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Json;
import tr.smartcity.common.JsonException;
import tr.smartcity.common.LineServer;
import tr.smartcity.common.PeerInfo;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.gateway.Reason;
import tr.smartcity.monitoring.AlertObserver;
import tr.smartcity.monitoring.MetricEmitter;
import tr.smartcity.monitoring.MetricsObserver;
import tr.smartcity.monitoring.SecurityEvent;
import tr.smartcity.monitoring.SecurityEventBus;

/**
 * The {@code emergency} process of the Safety zone: Public Safety officers
 * log in here and trigger Emergency Override or switch streetlights; the
 * service signs the command and sends it to the city's priority listener.
 *
 * <p>Listener: mutual TLS, client certificate CN {@code officer-01} only,
 * peers from {@code emergency.allowedPeers} only, its own small worker pool
 * and bounded queue. Requests and replies are single-line JSON with exactly
 * the fields shown:
 * <pre>
 * {"op":"LOGIN","user":..,"password":..}             -> {"ok":true,"token":..}
 * {"op":"OVERRIDE","token":..,"corridor":"corridor-a"} -> {"ok":true,"receipt":{..},"command":".."}
 * {"op":"STREETLIGHT","token":..,"light":"light-07","on":true} -> {"ok":true,"receipt":{..},"command":".."}
 * {"op":"LOGOUT","token":..}                         -> {"ok":true}
 * </pre>
 * {@code receipt} is the city's signed receipt of an EXECUTED command and
 * {@code command} the signed envelope line this service sent for it, as a
 * string. The officer's station can verify the receipt and, because the
 * receipt's {@code cmdHash} is the SHA-256 of that line, also see that it is
 * for the operation, target and moment it asked for. Every failure is
 * {@code {"ok":false,"error":code}} with code {@code bad_request},
 * {@code unauthorized}, {@code city_rejected}, {@code city_busy},
 * {@code in_doubt}, {@code city_unavailable}, {@code internal} or (queue
 * full) {@code busy}.
 *
 * <p>Monitoring, when {@code monitor.host} is configured: a
 * {@link MetricEmitter} bound to this service's own address reports the
 * timing {@code override.latency} and the counters {@code override.ok} and
 * {@code override.err}; a failed login or an unknown session token is
 * published on a {@link SecurityEventBus} as a BAD_SESSION rejection, which
 * its observers turn into the counter {@code reject.bad_session} and a
 * coalesced alert. These figures describe the service's own work only; its
 * availability is measured from outside by the availability probe.
 *
 * <p>Files, all under {@code <runDir>/emergency/}: the provisioned
 * {@code tls.p12}, {@code tls.pass}, {@code trust.p12}, {@code emergency.key}
 * and {@code cap-emergency.token}; and the service's own {@code officers.txt},
 * {@code seed-officers.txt} and {@code seq.state}.
 */
public final class EmergencyMain {
    /** Process name in metrics and security events. */
    public static final String PROC = "emergency";

    private static final String OFFICER_CN = "officer-01";
    private static final Pattern CORRIDOR = Pattern.compile("corridor-[a-z0-9]{1,16}");
    private static final Pattern LIGHT = Pattern.compile("light-[a-z0-9]{1,16}");

    private final Config cfg;
    private final Path dir;
    // Assigned by start() under the lock and read by the listener's worker threads without it: volatile.
    private volatile Set<InetAddress> allowedPeers;
    private volatile OfficerAuth auth;
    private volatile OverrideService overrides;
    private LineServer server;
    private volatile MetricEmitter emitter;
    private volatile SecurityEventBus bus;

    /** Creates the service from a profile; nothing is opened until {@link #start}. */
    public EmergencyMain(Config cfg) {
        this.cfg = cfg;
        this.dir = Path.of(cfg.get("runDir")).resolve("emergency");
    }

    /**
     * Factory for in-process use by tests: the service over the provisioned
     * run directory with the hardened profile's dev address (127.0.20.1),
     * peer allowlist and pool sizes, an ephemeral port (read it with
     * {@link #port} after start) and the given city priority listener.
     * {@code overrides} replaces individual config keys.
     */
    public static EmergencyMain loopback(Path runDir, InetAddress cityHost, int cityPriorityPort,
            Map<String, String> overrides) {
        Map<String, String> m = new HashMap<>();
        m.put("runDir", runDir.toString());
        m.put("emergency.host", "127.0.20.1");
        m.put("emergency.port", "0");
        m.put("emergency.allowedPeers", "127.0.0.1,127.0.20.9"); // loopback and the dev officer station
        m.put("emergency.workers", "4");
        m.put("emergency.queue", "32");
        m.put("emergency.cityPool", "2");
        m.put("emergency.cityTimeoutMs", "1000");
        m.put("city.host", cityHost.getHostAddress());
        m.put("city.priority.port", Integer.toString(cityPriorityPort));
        m.putAll(overrides);
        return new EmergencyMain(Config.of(m));
    }

    /**
     * Loads keys and officers and starts the listener. Throws if key
     * material is missing, a state file is damaged or the port cannot be
     * bound; whatever was opened is closed again.
     */
    public synchronized void start() throws IOException, GeneralSecurityException {
        if (auth != null) {
            throw new IllegalStateException("emergency was already started");
        }
        try {
            auth = new OfficerAuth(dir, System::currentTimeMillis, Long.parseLong(cfg.get("session.lifetimeMin",
                    Long.toString(OfficerAuth.SESSION_MS / 60_000))) * 60_000L);
            emitter = MetricEmitter.forService(cfg, PROC, dir.resolve("metrics.key"));
            bus = new SecurityEventBus();
            bus.subscribe(new MetricsObserver(emitter));
            bus.subscribe(new AlertObserver(emitter));
            allowedPeers = new HashSet<>();
            for (String a : cfg.get("emergency.allowedPeers").split(",")) {
                if (!a.isBlank()) {
                    allowedPeers.add(InetAddress.getByName(a.trim()));
                }
            }
            char[] pass = Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
            Path p12 = dir.resolve("tls.p12");
            Path trust = dir.resolve("trust.p12");
            PublicKey receiptKey = Crypto.loadPublic(
                    Path.of(cfg.get("runDir")).resolve("pub").resolve("city-receipt.pub"));
            // The link to the city leaves from this zone's own address; the city checks it.
            overrides = new OverrideService(dir, receiptKey, TlsContexts.client(p12, pass, trust, pass),
                    new InetSocketAddress(host(), 0), new InetSocketAddress(
                            InetAddress.getByName(cfg.get("city.host")), cfg.getInt("city.priority.port")),
                    cfg.getInt("emergency.cityPool"), cfg.getInt("emergency.cityTimeoutMs"));
            server = new LineServer("emergency", TlsContexts.server(p12, pass, trust, pass),
                    new InetSocketAddress(host(), cfg.getInt("emergency.port")), true, Set.of(OFFICER_CN),
                    cfg.getInt("emergency.workers"), cfg.getInt("emergency.queue"), error("busy"), this::handle);
            server.start();
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            stop();
            throw e;
        }
    }

    /** Stops the listener and closes the connections to the city. Sessions are forgotten. */
    public synchronized void stop() {
        if (server != null) {
            server.stop();
        }
        if (overrides != null) {
            overrides.close();
        }
        if (bus != null) {
            bus.close();
        }
        if (emitter != null) {
            emitter.close();
        }
    }

    /** The address the listener binds to. */
    public InetAddress host() throws IOException {
        return InetAddress.getByName(cfg.get("emergency.host"));
    }

    /** The bound port of the listener (after start). */
    public synchronized int port() {
        return server.port();
    }

    /** Runs the emergency service: {@code EmergencyMain <config.properties>}. Stops cleanly on SIGTERM. */
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: EmergencyMain <config.properties>");
            System.exit(2);
        }
        EmergencyMain service = new EmergencyMain(Config.load(Path.of(args[0])));
        Runtime.getRuntime().addShutdownHook(new Thread(service::stop, "emergency-shutdown"));
        service.start();
        System.out.println("emergency: listening on " + service.host().getHostAddress() + ":" + service.port());
        new CountDownLatch(1).await(); // every thread of the service is a daemon: keep the process alive
    }

    /**
     * Handles one request line of an officer station. A peer outside the
     * allowlist is dropped without a reply; everything else gets one of the
     * replies of the class comment. Never throws.
     */
    String handle(String line, PeerInfo peer) {
        if (peer.address() == null || !allowedPeers.contains(peer.address()) || !OFFICER_CN.equals(peer.certCn())) {
            return null;
        }
        try {
            Map<String, Object> m = Json.parseObject(line);
            switch (Json.getString(m, "op")) {
                case "LOGIN": {
                    Json.requireKeys(m, "op", "user", "password");
                    String token = auth.login(Json.getString(m, "user"), Json.getString(m, "password"),
                            peer.address().getHostAddress() + "/" + peer.certCn());
                    if (token == null) {
                        // The user field is attacker-chosen text: only the name of a known officer is repeated.
                        String user = Json.getString(m, "user");
                        return unauthorized("officer login failed for "
                                + (auth.knows(user) ? "user " + user : "<unknown user>"), peer);
                    }
                    return Json.write(reply("token", token));
                }
                case "OVERRIDE": {
                    Json.requireKeys(m, "op", "token", "corridor");
                    String token = Json.getString(m, "token");
                    String corridor = matching(m, "corridor", CORRIDOR);
                    String officer = auth.officer(token);
                    return officer == null ? unauthorized("OVERRIDE with an unknown or expired session", peer)
                            : outcome(officer, "OVERRIDE " + corridor, timedOverride(corridor));
                }
                case "STREETLIGHT": {
                    Json.requireKeys(m, "op", "token", "light", "on");
                    String token = Json.getString(m, "token");
                    String light = matching(m, "light", LIGHT);
                    if (!(m.get("on") instanceof Boolean on)) {
                        throw new JsonException("field 'on' must be true or false");
                    }
                    String officer = auth.officer(token);
                    return officer == null ? unauthorized("STREETLIGHT with an unknown or expired session", peer)
                            : outcome(officer, "STREETLIGHT " + light + " " + on, overrides.streetlight(light, on));
                }
                case "LOGOUT": {
                    Json.requireKeys(m, "op", "token");
                    auth.logout(Json.getString(m, "token"));
                    return Json.write(Map.of("ok", true));
                }
                default:
                    return error("bad_request");
            }
        } catch (JsonException e) {
            return error("bad_request");
        } catch (IOException e) {
            return error("city_unavailable");
        } catch (RuntimeException e) {
            System.err.println("emergency: request failed: " + e);
            return error("internal");
        }
    }

    /** Sends the override and reports how long it took and whether the city executed it. */
    private OverrideService.Sent timedOverride(String corridor) throws IOException {
        long start = System.nanoTime();
        boolean executed = false;
        try {
            OverrideService.Sent sent = overrides.override(corridor);
            executed = "EXECUTED".equals(sent.receipt().status());
            return sent;
        } finally {
            emitter.timing("override.latency", (System.nanoTime() - start) / 1000);
            emitter.count(executed ? "override.ok" : "override.err");
        }
    }

    /**
     * Publishes a failed authentication as a security event and returns the
     * reply for it. The peer address comes first, so it survives any
     * shortening of the text; {@code what} must not contain client input.
     */
    private String unauthorized(String what, PeerInfo peer) {
        bus.publish(SecurityEvent.rejected(PROC, Reason.BAD_SESSION,
                "from " + peer.address().getHostAddress() + ": " + what));
        return error("unauthorized");
    }

    /** Turns the city's verified receipt into the reply and notes who asked for what. */
    private static String outcome(String officer, String what, OverrideService.Sent sent) {
        Receipt r = sent.receipt();
        System.out.println("emergency: " + officer + " " + what + " -> " + r.status()
                + (r.reason() == null ? "" : " " + r.reason()) + ", audit index " + r.auditIdx());
        return switch (r.status()) {
            case "EXECUTED" -> {
                Map<String, Object> m = reply("receipt", Json.parseObject(r.toJson()));
                m.put("command", sent.command());
                yield Json.write(m);
            }
            case "IN_DOUBT" -> error("in_doubt");
            default -> error("BUSY".equals(r.reason()) ? "city_busy" : "city_rejected");
        };
    }

    private static Map<String, Object> reply(String key, Object value) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", true);
        m.put(key, value);
        return m;
    }

    private static String error(String code) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", false);
        m.put("error", code);
        return Json.write(m);
    }

    private static String matching(Map<String, Object> m, String key, Pattern pattern) {
        String s = Json.getString(m, key);
        if (!pattern.matcher(s).matches()) {
            throw new JsonException("field '" + key + "' has an invalid format");
        }
        return s;
    }
}
