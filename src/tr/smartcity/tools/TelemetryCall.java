package tr.smartcity.tools;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.Callable;

import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.LineClient;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.gateway.TelemetryReply;

/**
 * One Grid Telemetry read as an {@link AvailabilityProbe} call: a signed
 * {@code GET_TELEMETRY} sent to the city's priority listener under the
 * monitor identity ({@code monitor.key}, {@code cap-monitor.token}, the
 * monitor's client certificate, source address {@code monitor.host}), the
 * only identity and flow allowed to read telemetry. It answers true only for
 * readings signed by the city for exactly this request.
 *
 * <p>Sequence numbers come from the clock ({@code 2 * milliseconds + lane}),
 * so they keep rising over a restart without a counter file, and two users of
 * the identity (the monitor on lane 0, a command-line probe on lane 1) never
 * produce the same number. The city's sliding window of 1024 then tolerates
 * replies that overtake each other by up to half a second.
 */
public final class TelemetryCall implements Callable<Boolean>, Closeable {
    /** The grid segment that is read. */
    public static final String SEGMENT = "grid-north";

    private static final String KEY_ID = "monitor";
    private static final int TIMEOUT_MS = 1000;

    private final PrivateKey key;
    private final String cap;
    private final PublicKey cityReceiptKey;
    private final LineClient client;
    private final int lane;
    private long lastSeq; // guarded by this

    /**
     * Loads the monitor identity from {@code <runDir>/monitor/} and prepares
     * the connection to {@code city.host}:{@code city.priority.port}; nothing
     * is dialled before the first call. {@code lane} is 0 for the monitor
     * process and 1 for any other user of the identity.
     */
    public TelemetryCall(Config cfg, int lane) throws IOException, GeneralSecurityException {
        if (lane != 0 && lane != 1) {
            throw new IllegalArgumentException("lane must be 0 or 1");
        }
        Path run = Path.of(cfg.get("runDir"));
        Path dir = run.resolve("monitor");
        this.lane = lane;
        this.key = Crypto.loadPrivate(dir.resolve(KEY_ID + ".key"));
        this.cap = Files.readString(dir.resolve("cap-" + KEY_ID + ".token")).trim();
        this.cityReceiptKey = Crypto.loadPublic(run.resolve("pub").resolve("city-receipt.pub"));
        char[] pass = Files.readString(dir.resolve("tls.pass")).trim().toCharArray();
        this.client = new LineClient(TlsContexts.client(dir.resolve("tls.p12"), pass, dir.resolve("trust.p12"), pass),
                new InetSocketAddress(InetAddress.getByName(cfg.get("monitor.host")), 0),
                new InetSocketAddress(InetAddress.getByName(cfg.get("city.host")), cfg.getInt("city.priority.port")),
                TIMEOUT_MS);
    }

    /** Reads the segment once; true if the city answered with readings signed for this very request. */
    @Override
    public Boolean call() throws IOException {
        Envelope e = Envelope.create("GET_TELEMETRY", SEGMENT, Map.of(), KEY_ID, KEY_ID, cap, nextSeq(),
                System.currentTimeMillis(), key);
        // A refusal is an ordinary receipt, which fromJson rejects: the probe then counts a failure.
        TelemetryReply r = TelemetryReply.fromJson(client.request(e.toJson()));
        return r.verify(cityReceiptKey) && e.cmdId().equals(r.cmdId()) && "EXECUTED".equals(r.status())
                && SEGMENT.equals(r.readings().get("segment"));
    }

    /** Closes the connection to the city. */
    @Override
    public void close() {
        client.close();
    }

    private synchronized long nextSeq() {
        lastSeq = Math.max(lastSeq + 2, 2 * System.currentTimeMillis() + lane);
        return lastSeq;
    }
}
