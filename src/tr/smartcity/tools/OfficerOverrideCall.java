package tr.smartcity.tools;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.Json;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.Receipt;
import tr.smartcity.common.TlsContexts;

/**
 * One Emergency Override as an {@link AvailabilityProbe} call, made the way
 * an officer's station makes it: from the Safety LAN, over mutual TLS with
 * the officer certificate in {@code <runDir>/officer/}, after a password
 * login. The service is therefore measured from outside, through its whole
 * path (emergency listener, signing, the city's priority listener, audit),
 * and the answer counts only if it carries the city's signed EXECUTED receipt
 * for this very request. The reply carries the signed command line the
 * emergency service sent, and the station binds the receipt to its request
 * through it: the SHA-256 of that line must be the receipt's
 * {@code cmdHash}, the command must be an EMERGENCY_OVERRIDE for the
 * corridor asked for, neither the command's nor the city's timestamp may be
 * older than the moment this call started (less {@value #SKEW_MS} ms for
 * clock differences), and the receipt's command id must not have been
 * accepted before. A compromised or
 * faulty emergency service therefore cannot pass off an old receipt as a
 * fresh override.
 *
 * <p>The officer's name and password come from the first line
 * ({@code user password}) of the file named by the environment variable
 * {@code PROBE_OFFICER_FILE}; without it, from the environment variables
 * {@code PROBE_OFFICER_USER} and {@code PROBE_OFFICER_PASS}; when those are
 * not set either, the first line of {@code <runDir>/emergency/seed-officers.txt}
 * is used (readable only where the emergency service's files are). A session
 * that expired is renewed by the next call; the call that met the expiry
 * counts as a failure.
 */
final class OfficerOverrideCall implements Callable<Boolean>, Closeable {
    /** The corridor every probe overrides; repeating an override only extends its hold. */
    static final String CORRIDOR = "corridor-a";

    /** Allowed difference between this station's clock and the city's, in milliseconds. */
    static final long SKEW_MS = 1000;
    /** Number of accepted command ids remembered; older ones are already excluded by their timestamp. */
    static final int REMEMBERED = 1024;

    private static final int TIMEOUT_MS = 1000;

    private final String user;
    private final String password;
    private final PublicKey cityReceiptKey;
    private final LineClient client;
    private volatile String token;
    /** Command ids of the receipts accepted most recently, oldest first; guarded by itself. */
    private final LinkedHashSet<String> accepted = new LinkedHashSet<>();

    /** Loads the officer certificate and the credentials; nothing is dialled before {@link #login}. */
    OfficerOverrideCall(Config cfg) throws IOException, GeneralSecurityException {
        Path run = Path.of(cfg.get("runDir"));
        String u = System.getenv("PROBE_OFFICER_USER");
        String p = System.getenv("PROBE_OFFICER_PASS");
        // PROBE_OFFICER_FILE names a file whose first line is "user password" (for example a
        // systemd credential); it wins, so that the password need not be in the environment.
        String file = System.getenv("PROBE_OFFICER_FILE");
        if (file != null || u == null || p == null) {
            Path seed = file != null ? Path.of(file) : run.resolve("emergency").resolve("seed-officers.txt");
            List<String> lines = Files.readAllLines(seed);
            String[] first = lines.isEmpty() ? new String[0] : lines.get(0).trim().split(" ");
            if (first.length != 2) {
                throw new IOException("no officer credentials in " + seed
                        + ": set PROBE_OFFICER_FILE, or PROBE_OFFICER_USER and PROBE_OFFICER_PASS");
            }
            u = first[0];
            p = first[1];
        }
        this.user = u;
        this.password = p;
        this.cityReceiptKey = Crypto.loadPublic(run.resolve("pub").resolve("city-receipt.pub"));
        Path dir = run.resolve("officer");
        char[] pass = Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
        this.client = new LineClient(TlsContexts.client(dir.resolve("tls.p12"), pass, dir.resolve("trust.p12"), pass),
                stationAddress(cfg), new InetSocketAddress(InetAddress.getByName(cfg.get("emergency.host")),
                        cfg.getInt("emergency.port")), TIMEOUT_MS);
    }

    /**
     * The source address of the officer station: {@code probe.host}, port
     * chosen by the system. The emergency service serves that address only,
     * and on a host with several addresses in the Safety LAN the system would
     * otherwise pick the first one. Returns null (no address forced) if the
     * key is missing or this host does not own the address.
     */
    static InetSocketAddress stationAddress(Config cfg) throws IOException {
        String host = cfg.get("probe.host", null);
        if (host == null || host.isBlank()) {
            return null;
        }
        InetAddress address = InetAddress.getByName(host.trim());
        try (ServerSocket probe = new ServerSocket()) {
            probe.bind(new InetSocketAddress(address, 0)); // only tests that the address can be bound
        } catch (IOException e) {
            System.err.println("officer station: cannot bind " + host + " on this host, using the default source");
            return null;
        }
        return new InetSocketAddress(address, 0);
    }

    /** Opens a session unless one is open; throws IOException if the service refuses or cannot be reached. */
    synchronized void login() throws IOException {
        if (token != null) {
            return;
        }
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("op", "LOGIN");
        request.put("user", user);
        request.put("password", password);
        Map<String, Object> reply = Json.parseObject(client.request(Json.write(request)));
        if (!Boolean.TRUE.equals(reply.get("ok"))) {
            throw new IOException("officer login refused: " + reply.get("error"));
        }
        token = Json.getString(reply, "token");
    }

    /** Requests one override; true if the reply carries the city's signed EXECUTED receipt. */
    @Override
    public Boolean call() throws IOException {
        long started = System.currentTimeMillis();
        login();
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("op", "OVERRIDE");
        request.put("token", token);
        request.put("corridor", CORRIDOR);
        Map<String, Object> reply = Json.parseObject(client.request(Json.write(request)));
        if (!Boolean.TRUE.equals(reply.get("ok"))) {
            if ("unauthorized".equals(reply.get("error"))) {
                token = null; // session expired: the next call logs in again
            }
            return false;
        }
        Receipt r = Receipt.fromJson(Json.write(reply.get("receipt")));
        return r.verify(cityReceiptKey) && "EXECUTED".equals(r.status())
                && answers(r, reply.get("command"), started) && fresh(r, started);
    }

    /** True if {@code command} is the line the receipt was signed for and it is this call's override. */
    private static boolean answers(Receipt r, Object command, long startedMs) {
        if (!(command instanceof String line)
                || !Crypto.hex(Crypto.sha256(line.getBytes(StandardCharsets.UTF_8))).equals(r.cmdHash())) {
            return false;
        }
        try {
            Envelope e = Envelope.fromJson(line);
            return "EMERGENCY_OVERRIDE".equals(e.type()) && CORRIDOR.equals(e.target())
                    && e.cmdId().equals(r.cmdId()) && e.ts() >= startedMs - SKEW_MS;
        } catch (RuntimeException x) {
            return false; // not an envelope at all
        }
    }

    /** True if the receipt was signed after this call began and its command id was never accepted before. */
    private boolean fresh(Receipt r, long startedMs) {
        if (r.ts() < startedMs - SKEW_MS) {
            return false;
        }
        synchronized (accepted) {
            if (!accepted.add(r.cmdId())) {
                return false;
            }
            if (accepted.size() > REMEMBERED) {
                accepted.remove(accepted.iterator().next());
            }
            return true;
        }
    }

    /** Closes the connection to the emergency service. */
    @Override
    public void close() {
        client.close();
    }
}
