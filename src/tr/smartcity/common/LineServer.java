package tr.smartcity.common;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/**
 * TLS 1.3 server for the line protocol (one request line, one reply line,
 * persistent connections). Its resources are fixed: one acceptor thread, a
 * fixed pool of workers and a bounded queue of waiting connections. When the
 * queue is full a connection is answered with the busy reply and closed, so
 * load can never grow the server's memory or thread count.
 */
public final class LineServer {
    /** Longest accepted line in bytes, newline excluded. */
    public static final int MAX_LINE_BYTES = 4096;

    private static final int READ_TIMEOUT_MS = 5000;
    private static final int BUSY_TIMEOUT_MS = 1000;
    private static final int BUSY_BACKLOG = 16;

    private final String name;
    private final SSLContext ctx;
    private final InetSocketAddress bind;
    private final boolean needClientAuth;
    private final Set<String> allowedCns;
    private final int workers;
    private final byte[] busyReply;
    private final LineHandler handler;

    private final BlockingQueue<SSLSocket> queue;
    private final BlockingQueue<SSLSocket> busyQueue = new ArrayBlockingQueue<>(BUSY_BACKLOG);
    private final Set<SSLSocket> open = ConcurrentHashMap.newKeySet();
    private final List<Thread> threads = new ArrayList<>();
    private SSLServerSocket serverSocket;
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
        SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket();
        ss.setSSLParameters(TlsContexts.restrict(ss.getSSLParameters()));
        ss.setNeedClientAuth(needClientAuth);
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
            SSLSocket s;
            try {
                s = (SSLSocket) serverSocket.accept();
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
    private void serve(SSLSocket s) {
        try {
            s.setSoTimeout(READ_TIMEOUT_MS);
            s.startHandshake();
            String cn = null;
            if (needClientAuth) {
                cn = commonName(s);
                if (cn == null || !allowedCns.contains(cn)) {
                    return;
                }
            }
            PeerInfo peer = new PeerInfo(s.getInetAddress(), cn);
            InputStream in = new BufferedInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            String line;
            while (running && (line = readLine(in)) != null) {
                String reply = handler.handle(line, peer);
                if (reply == null) {
                    return;
                }
                out.write((reply + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (IOException | RuntimeException e) {
            // Handshake failure, timeout, oversized line or handler error: drop the connection.
        } finally {
            close(s);
        }
    }

    /** Tells a connection that found the queue full to back off, then closes it. */
    private void rejectBusy(SSLSocket s) {
        try {
            s.setSoTimeout(BUSY_TIMEOUT_MS);
            s.startHandshake();
            OutputStream out = s.getOutputStream();
            out.write(busyReply);
            out.flush();
            // Swallow the request already on its way; closing with unread data
            // would reset the connection and could destroy the reply.
            readLine(new BufferedInputStream(s.getInputStream()));
        } catch (IOException e) {
            // The peer gave up first; nothing to tell it.
        } finally {
            close(s);
        }
    }

    private static void pause() {
        try {
            Thread.sleep(10);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void close(SSLSocket s) {
        open.remove(s);
        closeQuietly(s);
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
        ByteArrayOutputStream buf = new ByteArrayOutputStream(128);
        for (int b = in.read(); b != -1; b = in.read()) {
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
