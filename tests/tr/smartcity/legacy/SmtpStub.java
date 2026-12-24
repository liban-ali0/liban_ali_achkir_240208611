package tr.smartcity.legacy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/**
 * In-test SMTP server for one connection at a time: implicit TLS or STARTTLS, records
 * every client line and the raw DATA section exactly as it came over the wire.
 */
final class SmtpStub implements AutoCloseable {
    /** Client command lines in order (credentials still base64). */
    final List<String> lines = Collections.synchronizedList(new ArrayList<>());
    /** Lines of the DATA section as received, before dot-unstuffing, without the final ".". */
    final List<String> rawData = Collections.synchronizedList(new ArrayList<>());
    /** Set if the server side failed, e.g. the client aborted the TLS handshake. */
    volatile Exception error;

    private final ServerSocket server;
    private final SSLContext ctx;
    private final boolean startTls;
    private final String authLine;
    private final Thread thread;

    /** @param authLine the capability to announce, e.g. "AUTH LOGIN PLAIN" */
    SmtpStub(SSLContext ctx, boolean startTls, String authLine) throws IOException {
        this.ctx = ctx;
        this.startTls = startTls;
        this.authLine = authLine;
        this.server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        this.thread = new Thread(this::serve, "smtp-stub");
        thread.setDaemon(true);
        thread.start();
    }

    int port() {
        return server.getLocalPort();
    }

    /** The message as the receiving server would store it: dots unstuffed, CRLF line ends. */
    String message() {
        StringBuilder sb = new StringBuilder();
        synchronized (rawData) {
            for (String l : rawData) {
                sb.append(l.startsWith(".") ? l.substring(1) : l).append("\r\n");
            }
        }
        return sb.toString();
    }

    @Override
    public void close() throws IOException {
        server.close();
        try {
            thread.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void serve() {
        while (!server.isClosed()) {
            try (Socket plain = server.accept()) {
                plain.setSoTimeout(5000);
                Socket s = startTls ? plain : tls(plain);
                boolean secured = !startTls;
                say(s, "220 stub ESMTP");
                while (true) {
                    String line = read(s.getInputStream());
                    lines.add(line);
                    String cmd = line.toUpperCase();
                    if (cmd.startsWith("EHLO")) {
                        say(s, "250-stub greets you");
                        say(s, secured ? "250-" + authLine : "250-STARTTLS");
                        say(s, "250 SIZE 1000000");
                    } else if (cmd.equals("STARTTLS")) {
                        say(s, "220 go ahead");
                        s = tls(plain);
                        secured = true;
                    } else if (cmd.startsWith("AUTH PLAIN ")) {
                        say(s, "235 ok");
                    } else if (cmd.equals("AUTH LOGIN")) {
                        say(s, "334 VXNlcm5hbWU6");
                        lines.add(read(s.getInputStream()));
                        say(s, "334 UGFzc3dvcmQ6");
                        lines.add(read(s.getInputStream()));
                        say(s, "235 ok");
                    } else if (cmd.startsWith("MAIL FROM:") || cmd.startsWith("RCPT TO:")) {
                        say(s, "250 ok");
                    } else if (cmd.equals("DATA")) {
                        say(s, "354 end with .");
                        for (String d = read(s.getInputStream()); !d.equals("."); d = read(s.getInputStream())) {
                            rawData.add(d);
                        }
                        say(s, "250 queued");
                    } else if (cmd.equals("QUIT")) {
                        say(s, "221 bye");
                        break;
                    } else {
                        say(s, "500 what");
                    }
                }
            } catch (Exception e) {
                if (!server.isClosed()) {
                    error = e;
                }
            }
        }
    }

    private Socket tls(Socket plain) throws IOException {
        SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(plain, null, plain.getPort(), false);
        s.setUseClientMode(false);
        s.startHandshake();
        return s;
    }

    private static void say(Socket s, String line) throws IOException {
        OutputStream out = s.getOutputStream();
        out.write((line + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    /** Reads up to CRLF; a bare CR or LF stays inside the line so a test would see it. */
    private static String read(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int prev = -1;
        while (true) {
            int b = in.read();
            if (b < 0) {
                throw new IOException("client closed");
            }
            if (prev == '\r' && b == '\n') {
                byte[] bytes = buf.toByteArray();
                return new String(bytes, 0, bytes.length - 1, StandardCharsets.UTF_8);
            }
            buf.write(b);
            prev = b;
        }
    }
}
