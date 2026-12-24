package tr.smartcity.common;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * TLS 1.3 client for the line protocol. It keeps one connection open so the
 * handshake is not paid per request, and lets one request at a time use it.
 * The server certificate must chain to the trust store and name the address
 * (or host name) that was dialled.
 */
public final class LineClient implements Closeable {
    /**
     * A connection idle longer than this is replaced before use. It is below
     * the server's 5 s idle timeout, so the server has not yet closed it.
     */
    public static final int IDLE_RECONNECT_MS = 3000;

    private final SSLContext ctx;
    private final InetSocketAddress local;
    private final InetSocketAddress remote;
    private final int timeoutMs;

    private SSLSocket socket;
    private InputStream in;
    private OutputStream out;
    private long lastUsedNanos;
    private final AtomicInteger connects = new AtomicInteger();

    /**
     * Creates a client; nothing is connected until the first request. local is
     * the source address to bind to (null lets the OS choose); timeoutMs limits
     * both connecting and waiting for a reply.
     */
    public LineClient(SSLContext ctx, InetSocketAddress local, InetSocketAddress remote, int timeoutMs) {
        this.ctx = ctx;
        this.local = local;
        this.remote = remote;
        this.timeoutMs = timeoutMs;
    }

    /**
     * Sends one line and returns the reply line. The line is written at most
     * once: any failure after writing started is thrown, because the server may
     * already have acted on it and the caller must reconcile. Stale connections
     * are avoided beforehand by replacing one that has been idle too long. Only
     * a failed connect, where nothing was sent, is retried once.
     */
    public synchronized String request(String line) throws IOException {
        if (line.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("a request must be a single line");
        }
        if (socket != null && System.nanoTime() - lastUsedNanos > IDLE_RECONNECT_MS * 1_000_000L) {
            close();
        }
        if (socket == null) {
            try {
                connect();
            } catch (SocketTimeoutException e) {
                throw e; // already waited the full timeout; do not double it
            } catch (IOException e) {
                connect();
            }
        }
        try {
            out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            String reply = LineServer.readLine(in);
            if (reply == null) {
                throw new EOFException("connection closed by " + remote);
            }
            lastUsedNanos = System.nanoTime();
            return reply;
        } catch (IOException e) {
            close();
            throw e;
        }
    }

    /** How many connections (TLS handshakes) this client has completed so far. */
    public int connects() {
        return connects.get();
    }

    /** Closes the connection; a later request opens a new one. */
    @Override
    public synchronized void close() {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException e) {
                // Nothing useful can be done about a failed close.
            }
            socket = null;
        }
    }

    private void connect() throws IOException {
        Socket raw = new Socket();
        try {
            if (local != null) {
                raw.bind(local);
            }
            raw.connect(remote, timeoutMs);
            raw.setSoTimeout(timeoutMs);
            SSLSocket s = (SSLSocket) ctx.getSocketFactory()
                    .createSocket(raw, remote.getHostString(), remote.getPort(), true);
            SSLParameters params = TlsContexts.restrict(s.getSSLParameters());
            params.setEndpointIdentificationAlgorithm("HTTPS"); // check the certificate's SAN
            s.setSSLParameters(params);
            s.startHandshake();
            socket = s;
            connects.incrementAndGet();
            in = new BufferedInputStream(s.getInputStream());
            out = s.getOutputStream();
        } catch (IOException e) {
            raw.close();
            throw e;
        }
    }
}
