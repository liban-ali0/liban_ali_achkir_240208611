package tr.smartcity.common;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * TLS 1.3 server for the line protocol (one request line, one reply line,
 * persistent connections). Its resources are fixed: one acceptor thread, a
 * fixed pool of workers and a bounded queue of waiting connections. When the
 * queue is full a connection is answered with the busy reply and closed, so
 * load can never grow the server's memory or thread count. A watchdog puts an
 * absolute deadline on every handshake, request line and reply, so a slow
 * peer cannot hold a worker by trickling bytes.
 */
public final class LineServer {
    /** Longest accepted line in bytes, newline excluded. */
    public static final int MAX_LINE_BYTES = 4096;

    /** Idle wait for a request, and the deadline of each handshake, line and reply. */
    private static final int READ_TIMEOUT_MS = 5000;
    /** Deadline for the whole busy-reply exchange. */
    private static final int BUSY_TIMEOUT_MS = 1000;
    private static final int BUSY_BACKLOG = 16;

    /** One timer thread for all servers; it closes sockets whose deadline passed. */
    private static final ScheduledExecutorService WATCHDOG = newWatchdog();

    private final String name;
    private final SSLContext ctx;
    private final InetSocketAddress bind;
    private final boolean needClientAuth;
    private final Set<String> allowedCns;
    private final int workers;
    private final byte[] busyReply;
    private final LineHandler handler;

    private final BlockingQueue<Socket> queue;
    private final BlockingQueue<Socket> busyQueue = new ArrayBlockingQueue<>(BUSY_BACKLOG);
    private final Set<Socket> open = ConcurrentHashMap.newKeySet();
    private final List<Thread> threads = new ArrayList<>();
    /** Written under the lock by start(); volatile because the acceptor thread reads it without the lock. */
    private volatile ServerSocket serverSocket;
    private volatile boolean running;

    /**
     * Creates a server (not yet listening). With needClientAuth the client must
     * present a certificate whose CN is in allowedCns; otherwise allowedCns is ignored.
     */
    public LineServer(String name, SSLContext ctx, InetSocketAddress bind, boolean needClientAuth,
            Set<String> allowedCns, int workers, int queueCapacity, String busyReply, LineHandler h) {
        this.name = name;
        this.ctx = ctx;
        this.bind = bind;
        this.needClientAuth = needClientAuth;
        this.allowedCns = Set.copyOf(allowedCns);
        this.workers = workers;
        this.busyReply = (busyReply + "\n").getBytes(StandardCharsets.UTF_8);
        this.handler = h;
        this.queue = new ArrayBlockingQueue<>(queueCapacity);
    }

    /** Binds the listening socket and starts the acceptor and worker threads. */
    public synchronized void start() throws IOException {
        if (serverSocket != null) {
            throw new IllegalStateException(name + " was already started");
        }
        // A plain listening socket: TLS is layered on by the worker, which lets
        // the watchdog close the raw socket without ever blocking.
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        try {
            ss.bind(bind);
        } catch (IOException e) {
            ss.close();
            throw e;
        }
        serverSocket = ss;
        running = true;
        spawn("acceptor", this::acceptLoop);
        spawn("busy", this::busyLoop);
        for (int i = 0; i < workers; i++) {
            spawn("worker-" + i, this::workerLoop);
        }
    }

    /** Stops listening and closes every connection. The server cannot be restarted. */
    public synchronized void stop() {
        running = false;
        closeQuietly(serverSocket);
        threads.forEach(Thread::interrupt);
        open.forEach(LineServer::closeQuietly);
        queue.clear();
        busyQueue.clear();
    }

    /** Number of accepted connections waiting for a free worker. */
    public int queued() {
        return queue.size();
    }

    /** The port actually bound (useful when binding to port 0). */
    public synchronized int port() {
        return serverSocket.getLocalPort();
    }

    private void spawn(String role, Runnable body) {
        Thread t = new Thread(body, name + "-" + role);
        t.setDaemon(true);
        threads.add(t);
        t.start();
    }

    /** Acceptor: never reads from a connection, only hands it to a queue. */
    private void acceptLoop() {
        while (running) {
            Socket s;
            try {
                s = serverSocket.accept();
            } catch (IOException e) {
                pause(); // closed by stop(), or e.g. out of file descriptors: do not spin
                continue;
            }
            open.add(s);
            if (!running) {
                close(s);
            } else if (!queue.offer(s) && !busyQueue.offer(s)) {
                close(s); // even the busy-reply backlog is full: drop without a reply
            }
        }
    }

    private void workerLoop() {
        while (running) {
            try {
                serve(queue.take());
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void busyLoop() {
        while (running) {
            try {
                rejectBusy(busyQueue.take());
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    /** Serves one connection until the peer closes it, misbehaves or goes idle. */
    private void serve(Socket raw) {
        Future<?> deadline = deadline(raw, READ_TIMEOUT_MS);
        SSLSocket s = null;
        try {
            raw.setSoTimeout(READ_TIMEOUT_MS);
            s = handshake(raw);
            String cn = null;
            if (needClientAuth) {
                cn = commonName(s);
                if (cn == null || !allowedCns.contains(cn)) {
                    return;
                }
            }
            deadline.cancel(false);
            PeerInfo peer = new PeerInfo(raw.getInetAddress(), cn);
            InputStream in = new BufferedInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            while (running) {
                // The idle wait gets its own absolute deadline: the socket timeout alone
                // restarts on every raw byte, so a peer trickling a partial TLS record
                // (which yields no plaintext) could otherwise hold this worker for ever.
                deadline = deadline(raw, READ_TIMEOUT_MS);
                int first = in.read();
                deadline.cancel(false);
                if (first == -1) {
                    return;
                }
                deadline = deadline(raw, READ_TIMEOUT_MS);
                String line = readLine(first, in);
                deadline.cancel(false);
                String reply = line == null ? null : handler.handle(line, peer);
                if (reply == null) {
                    return;
                }
                deadline = deadline(raw, READ_TIMEOUT_MS);
                out.write((reply + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
                deadline.cancel(false);
            }
        } catch (IOException | RuntimeException e) {
            // Handshake failure, deadline, oversized line or handler error: drop the connection.
        } finally {
            deadline.cancel(false);
            close(raw, s);
        }
    }

    /** Tells a connection that found the queue full to back off, then closes it. */
    private void rejectBusy(Socket raw) {
        Future<?> deadline = deadline(raw, BUSY_TIMEOUT_MS);
        SSLSocket s = null;
        try {
            s = handshake(raw);
            OutputStream out = s.getOutputStream();
            out.write(busyReply);
            out.flush();
            // Swallow the request already on its way; closing with unread data
            // would reset the connection and could destroy the reply.
            readLine(new BufferedInputStream(s.getInputStream()));
        } catch (IOException | RuntimeException e) {
            // The peer gave up or ran out of time; nothing to tell it.
        } finally {
            deadline.cancel(false);
            close(raw, s);
        }
    }

    /** Layers server-side TLS 1.3 over an accepted socket and completes the handshake. */
    private SSLSocket handshake(Socket raw) throws IOException {
        SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(
                raw, raw.getInetAddress().getHostAddress(), raw.getPort(), true);
        s.setUseClientMode(false);
        SSLParameters params = TlsContexts.restrict(s.getSSLParameters());
        params.setNeedClientAuth(needClientAuth);
        s.setSSLParameters(params);
        s.startHandshake();
        return s;
    }

    /** Schedules the raw socket to be closed after ms; cancel it when the step is done. */
    private static Future<?> deadline(Socket raw, int ms) {
        return WATCHDOG.schedule(() -> closeQuietly(raw), ms, TimeUnit.MILLISECONDS);
    }

    private static ScheduledExecutorService newWatchdog() {
        ScheduledThreadPoolExecutor ex = new ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, "line-watchdog");
            t.setDaemon(true);
            return t;
        });
        ex.setRemoveOnCancelPolicy(true);
        return ex;
    }

    private static void pause() {
        try {
            Thread.sleep(10);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void close(Socket raw) {
        open.remove(raw);
        closeQuietly(raw);
    }

    /** Polite TLS close (bounded by a deadline) followed by the raw close. */
    private void close(Socket raw, SSLSocket s) {
        Future<?> deadline = deadline(raw, BUSY_TIMEOUT_MS);
        closeQuietly(s);
        deadline.cancel(false);
        close(raw);
    }

    private static void closeQuietly(AutoCloseable c) {
        try {
            if (c != null) {
                c.close();
            }
        } catch (Exception e) {
            // Nothing useful can be done about a failed close.
        }
    }

    /** CN of the verified client certificate, or null if it has none. */
    private static String commonName(SSLSocket s) throws IOException {
        X509Certificate cert = (X509Certificate) s.getSession().getPeerCertificates()[0];
        try {
            for (Rdn rdn : new LdapName(cert.getSubjectX500Principal().getName()).getRdns()) {
                if (rdn.getType().equalsIgnoreCase("CN")) {
                    return rdn.getValue().toString();
                }
            }
        } catch (InvalidNameException e) {
            // Treated like a certificate without CN.
        }
        return null;
    }

    /**
     * Reads one UTF-8 line without its newline. Returns null at end of stream;
     * throws if the line is longer than {@link #MAX_LINE_BYTES}.
     */
    static String readLine(InputStream in) throws IOException {
        int first = in.read();
        return first == -1 ? null : readLine(first, in);
    }

    /** Rest of {@link #readLine(InputStream)} for a caller that already read the first byte. */
    private static String readLine(int first, InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(128);
        for (int b = first; b != -1; b = in.read()) {
            if (b == '\n') {
                return buf.toString(StandardCharsets.UTF_8);
            }
            if (buf.size() == MAX_LINE_BYTES) {
                throw new IOException("line longer than " + MAX_LINE_BYTES + " bytes");
            }
            buf.write(b);
        }
        return null;
    }
}
