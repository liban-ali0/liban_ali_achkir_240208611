package tr.smartcity.common;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;
import tr.smartcity.testkit.TestPki;

/** Tests the TLS 1.3 line transport: LineServer, LineClient and TlsContexts. */
public final class LineTransportTest implements Suite {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
    private static final Set<String> ALLOWED = Set.of("banking");

    private SSLContext serverCtx;
    private SSLContext bankingCtx;
    private SSLContext intruderCtx;
    private SSLContext noCertCtx;

    @Override
    public void run(T t) throws Exception {
        TestPki pki = TestPki.shared();
        char[] pw = pki.password();
        serverCtx = TlsContexts.server(pki.serverStore(), pw, pki.trustStore(), pw);
        bankingCtx = TlsContexts.client(pki.clientStore("banking"), pw, pki.trustStore(), pw);
        intruderCtx = TlsContexts.client(pki.clientStore("intruder"), pw, pki.trustStore(), pw);
        noCertCtx = TlsContexts.client(null, null, pki.trustStore(), pw);

        t.test("echo round trip over mTLS reports the peer CN and address", () -> {
            LineServer server = start(true, 2, 4, (line, peer) ->
                    line + "|" + peer.certCn() + "|" + peer.address().getHostAddress());
            // Binding the client to 127.0.0.2 shows the local address is honoured.
            InetSocketAddress local = new InetSocketAddress(InetAddress.getByName("127.0.0.2"), 0);
            try (LineClient c = new LineClient(bankingCtx, local, addr(server), 3000)) {
                T.eq("hello|banking|127.0.0.2", c.request("hello"));
                T.eq("çöş €|banking|127.0.0.2", c.request("çöş €"));
            } finally {
                server.stop();
            }
        });

        t.test("without client auth any client is served and certCn is null", () -> {
            LineServer server = start(false, 1, 2, (line, peer) -> line + "|" + peer.certCn());
            try (LineClient c = client(noCertCtx, server)) {
                T.eq("x|null", c.request("x"));
            } finally {
                server.stop();
            }
        });

        t.test("client without certificate is refused when needClientAuth", () -> {
            AtomicInteger calls = new AtomicInteger();
            LineServer server = start(true, 1, 2, counting(calls));
            try (LineClient c = client(noCertCtx, server)) {
                T.throwsEx(IOException.class, () -> c.request("hello"));
                T.eq(0, calls.get());
            } finally {
                server.stop();
            }
        });

        t.test("certificate with CN outside allowedCns is refused", () -> {
            AtomicInteger calls = new AtomicInteger();
            LineServer server = start(true, 1, 2, counting(calls));
            try (LineClient c = client(intruderCtx, server)) {
                T.throwsEx(IOException.class, () -> c.request("hello"));
                T.eq(0, calls.get());
            } finally {
                server.stop();
            }
        });

        t.test("4096-byte line is served, 5000-byte line closes the connection", () -> {
            AtomicInteger calls = new AtomicInteger();
            LineServer server = start(true, 1, 2, (line, peer) -> {
                calls.incrementAndGet();
                return "len=" + line.length();
            });
            try (LineClient c = client(bankingCtx, server)) {
                T.eq("len=4096", c.request("a".repeat(4096)));
            }
            try (SSLSocket s = rawSocket(bankingCtx, server, "TLSv1.3")) {
                OutputStream out = s.getOutputStream();
                out.write(("a".repeat(5000) + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
                T.check(closedByPeer(s), "server should close the connection without a reply");
                T.eq(1, calls.get());
            } finally {
                server.stop();
            }
        });

        t.test("1 worker blocked, capacity 2: the 4th connection gets busyReply", () -> {
            CountDownLatch entered = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            LineServer server = start(true, 1, 2, (line, peer) -> {
                if (line.equals("block")) {
                    entered.countDown();
                    await(release);
                }
                return "ok:" + line;
            });
            ExecutorService pool = Executors.newFixedThreadPool(3);
            LineClient c1 = client(bankingCtx, server);
            LineClient c2 = client(bankingCtx, server);
            LineClient c3 = client(bankingCtx, server);
            try (LineClient c4 = client(bankingCtx, server)) {
                Future<String> f1 = pool.submit(() -> c1.request("block"));
                T.check(entered.await(5, TimeUnit.SECONDS), "worker never took the first connection");
                Future<String> f2 = pool.submit(() -> c2.request("two"));
                Future<String> f3 = pool.submit(() -> c3.request("three"));
                waitFor(() -> server.queued() == 2, "two connections queued");

                T.eq("BUSY", c4.request("four"));

                // Connections are persistent, so the single worker moves on only
                // when the connection it is serving is closed.
                release.countDown();
                T.eq("ok:block", f1.get(5, TimeUnit.SECONDS));
                c1.close();
                T.eq("ok:two", f2.get(5, TimeUnit.SECONDS));
                c2.close();
                T.eq("ok:three", f3.get(5, TimeUnit.SECONDS));
                T.eq(0, server.queued());
            } finally {
                release.countDown();
                c1.close();
                c2.close();
                c3.close();
                pool.shutdownNow();
                server.stop();
            }
        });

        t.test("client reconnects once when its kept-alive connection has died", () -> {
            LineServer first = start(true, 1, 2, (line, peer) -> "first:" + line);
            InetSocketAddress addr = addr(first);
            try (LineClient c = new LineClient(bankingCtx, null, addr, 3000)) {
                T.eq("first:a", c.request("a"));
                first.stop();
                LineServer second = new LineServer("test2", serverCtx, addr, true, ALLOWED, 1, 2, "BUSY",
                        (line, peer) -> "second:" + line);
                second.start();
                try {
                    T.eq("second:b", c.request("b"));
                    T.eq("second:c", c.request("c"));
                } finally {
                    second.stop();
                }
                T.throwsEx(IOException.class, () -> c.request("d"));
            }
        });

        t.test("one LineClient is safe to share between threads", () -> {
            LineServer server = start(true, 1, 2, (line, peer) -> "r" + line);
            ExecutorService pool = Executors.newFixedThreadPool(4);
            try (LineClient c = client(bankingCtx, server)) {
                List<Future<Boolean>> results = new ArrayList<>();
                for (int th = 0; th < 4; th++) {
                    int base = th * 1000;
                    results.add(pool.submit(() -> {
                        for (int i = 0; i < 25; i++) {
                            String msg = String.valueOf(base + i);
                            if (!("r" + msg).equals(c.request(msg))) {
                                return false;
                            }
                        }
                        return true;
                    }));
                }
                for (Future<Boolean> f : results) {
                    T.check(f.get(10, TimeUnit.SECONDS), "a thread received another thread's reply");
                }
            } finally {
                pool.shutdownNow();
                server.stop();
            }
        });

        t.test("TLS 1.2 client is refused", () -> {
            LineServer server = start(false, 1, 2, (line, peer) -> line);
            try {
                T.throwsEx(IOException.class, () -> rawSocket(noCertCtx, server, "TLSv1.2").close());
            } finally {
                server.stop();
            }
        });

        t.test("client rejects a server whose certificate is from another CA", () -> {
            TestPki other = TestPki.create();
            char[] opw = other.password();
            SSLContext rogue = TlsContexts.server(other.serverStore(), opw, other.trustStore(), opw);
            AtomicInteger calls = new AtomicInteger();
            LineServer server = new LineServer("rogue", rogue, new InetSocketAddress(LOOPBACK, 0),
                    false, Set.of(), 1, 2, "BUSY", counting(calls));
            server.start();
            try (LineClient c = client(noCertCtx, server)) {
                T.throwsEx(IOException.class, () -> c.request("secret"));
                T.eq(0, calls.get());
            } finally {
                server.stop();
            }
        });

        t.test("client rejects a certificate that does not name the server address", () -> {
            // Signed by the trusted CA, but only valid for 127.0.0.9.
            SSLContext wrongName = TlsContexts.server(pki.serverStore("elsewhere", "ip:127.0.0.9"), pw,
                    pki.trustStore(), pw);
            LineServer server = new LineServer("wrongname", wrongName, new InetSocketAddress(LOOPBACK, 0),
                    false, Set.of(), 1, 2, "BUSY", (line, peer) -> line);
            server.start();
            try (LineClient c = client(noCertCtx, server)) {
                T.throwsEx(IOException.class, () -> c.request("secret"));
            } finally {
                server.stop();
            }
        });
    }

    private LineServer start(boolean needClientAuth, int workers, int capacity, LineHandler h)
            throws IOException {
        LineServer server = new LineServer("test", serverCtx, new InetSocketAddress(LOOPBACK, 0),
                needClientAuth, ALLOWED, workers, capacity, "BUSY", h);
        server.start();
        return server;
    }

    private static InetSocketAddress addr(LineServer server) {
        return new InetSocketAddress(LOOPBACK, server.port());
    }

    private static LineClient client(SSLContext ctx, LineServer server) {
        return new LineClient(ctx, null, addr(server), 8000);
    }

    private static LineHandler counting(AtomicInteger calls) {
        return (line, peer) -> {
            calls.incrementAndGet();
            return line;
        };
    }

    /** Opens a handshaken TLS socket restricted to one protocol version. */
    private static SSLSocket rawSocket(SSLContext ctx, LineServer server, String protocol) throws IOException {
        SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(LOOPBACK, server.port());
        try {
            s.setSoTimeout(3000);
            s.setEnabledProtocols(new String[] {protocol});
            s.startHandshake();
            return s;
        } catch (IOException e) {
            s.close();
            throw e;
        }
    }

    /** True if the peer ended the connection (EOF or reset) without sending data. */
    private static boolean closedByPeer(SSLSocket s) {
        try {
            InputStream in = s.getInputStream();
            return in.read() == -1;
        } catch (java.net.SocketTimeoutException e) {
            return false;
        } catch (IOException e) {
            return true;
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void waitFor(java.util.function.BooleanSupplier cond, String what)
            throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!cond.getAsBoolean()) {
            T.check(System.nanoTime() < deadline, "timed out waiting for: " + what);
            Thread.sleep(10);
        }
    }
}
