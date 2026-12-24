package tr.smartcity.legacy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.NoSuchAlgorithmException;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * Minimal SMTP submission client on the JDK alone (no JavaMail): one message with one
 * attachment to one recipient.
 *
 * Security properties:
 * <ul>
 * <li>The session is always encrypted before anything else is sent: implicit TLS
 *     (port 465) or STARTTLS (port 587). There is no plain-text mode; if the server does
 *     not offer STARTTLS the client stops.</li>
 * <li>The server certificate and its host name are validated against the JVM's default
 *     trust store (another {@link SSLContext} can be injected for tests).</li>
 * <li>The password is sent only inside TLS, is never printed (the trace shows
 *     {@code ***}) and never appears in an exception.</li>
 * <li>CR, LF and other control characters are refused in every header value and address,
 *     so a file name or subject cannot add headers or SMTP commands (header injection).</li>
 * </ul>
 */
public final class SmtpClient {
    /** Port of SMTP over implicit TLS. */
    public static final int PORT_IMPLICIT_TLS = 465;
    /** Port of SMTP submission with STARTTLS. */
    public static final int PORT_STARTTLS = 587;
    private static final int MAX_REPLY_LINE = 2048;
    private static final int MAX_REPLY_LINES = 64;
    private static final DateTimeFormatter RFC5322_DATE =
            DateTimeFormatter.ofPattern("EEE, d MMM yyyy HH:mm:ss Z", Locale.ENGLISH);

    private final String host;
    private final int port;
    private final String user;
    private final char[] password;
    private boolean startTls;
    private SSLContext sslContext;
    private int timeoutMs = 15000;
    private Consumer<String> trace = line -> { };

    /**
     * Creates a client. Port 587 selects STARTTLS, every other port implicit TLS
     * ({@link #startTls(boolean)} overrides this). A null or empty user sends without AUTH.
     */
    public SmtpClient(String host, int port, String user, char[] password) {
        this.host = headerValue("host", host);
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("invalid SMTP port: " + port);
        }
        this.port = port;
        this.user = user == null || user.isEmpty() ? null : headerValue("user", user);
        this.password = password == null ? new char[0] : password.clone();
        this.startTls = port == PORT_STARTTLS;
    }

    /** Chooses STARTTLS (true) or implicit TLS (false) regardless of the port. */
    public SmtpClient startTls(boolean on) {
        this.startTls = on;
        return this;
    }

    /** Uses this context instead of the JVM default one (tests: trust the test CA). Host-name checking stays on. */
    public SmtpClient sslContext(SSLContext context) {
        this.sslContext = Objects.requireNonNull(context);
        return this;
    }

    /** Sets the connect and read timeout (default 15 s). */
    public SmtpClient timeoutMs(int ms) {
        this.timeoutMs = ms;
        return this;
    }

    /** Receives every line of the dialogue ("C: ..." and "S: ..."), with credentials replaced by ***. */
    public SmtpClient trace(Consumer<String> sink) {
        this.trace = Objects.requireNonNull(sink);
        return this;
    }

    /** "implicit TLS" or "STARTTLS", for the start-up banner. */
    public String mode() {
        return startTls ? "STARTTLS" : "implicit TLS";
    }

    /**
     * Sends one message with the file attached. Throws an IOException (with the server's
     * reply, never with the password) if any step fails; nothing is retried.
     */
    public void send(String from, String to, String subject, String body, Path attachment) throws IOException {
        byte[] message = buildMessage(from, to, subject, body, attachment.getFileName().toString(),
                Files.readAllBytes(attachment), ZonedDateTime.now());
        try (Socket plain = new Socket()) {
            plain.connect(new InetSocketAddress(host, port), timeoutMs);
            plain.setSoTimeout(timeoutMs);
            Socket s = plain;
            if (!startTls) {
                s = secure(plain);
            }
            expect(s, 220);
            List<String> caps = ehlo(s);
            if (startTls) {
                if (!caps.contains("STARTTLS")) {
                    throw new IOException("SMTP server " + host + " does not offer STARTTLS; refusing to continue unencrypted");
                }
                command(s, "STARTTLS", 220);
                s = secure(plain);
                caps = ehlo(s); // capabilities announced before TLS are not trusted
            }
            if (user != null) {
                authenticate(s, caps);
            }
            command(s, "MAIL FROM:<" + address("from", from) + ">", 250);
            command(s, "RCPT TO:<" + address("to", to) + ">", 250, 251);
            command(s, "DATA", 354);
            writeData(s.getOutputStream(), message);
            trace.accept("C: (" + message.length + " bytes of message)");
            expect(s, 250);
            command(s, "QUIT", 221);
        }
    }

    /** Wraps the connected socket in TLS and checks the certificate chain and the host name. */
    private SSLSocket secure(Socket plain) throws IOException {
        SSLContext ctx = sslContext;
        if (ctx == null) {
            try {
                ctx = SSLContext.getDefault();
            } catch (NoSuchAlgorithmException e) {
                throw new IOException("no default TLS context", e);
            }
        }
        SSLSocket tls = (SSLSocket) ctx.getSocketFactory().createSocket(plain, host, port, true);
        SSLParameters params = tls.getSSLParameters();
        params.setEndpointIdentificationAlgorithm("HTTPS"); // host name must match the certificate
        tls.setSSLParameters(params);
        tls.startHandshake();
        trace.accept("-- TLS " + tls.getSession().getProtocol() + " established, certificate verified for " + host);
        return tls;
    }

    private List<String> ehlo(Socket s) throws IOException {
        // An address literal instead of the machine's name: nothing about the host leaks.
        List<String> reply = command(s, "EHLO [127.0.0.1]", 250);
        List<String> caps = new ArrayList<>();
        for (String line : reply.subList(1, reply.size())) {
            caps.add(line.substring(4).trim().toUpperCase(Locale.ROOT));
        }
        return caps;
    }

    /** AUTH PLAIN if the server offers it, else AUTH LOGIN. */
    private void authenticate(Socket s, List<String> caps) throws IOException {
        String mechanisms = caps.stream().filter(c -> c.startsWith("AUTH ") || c.startsWith("AUTH="))
                .map(c -> " " + c.substring(5) + " ").reduce("", String::concat);
        byte[] u = user.getBytes(StandardCharsets.UTF_8);
        byte[] p = utf8(password);
        try {
            if (mechanisms.contains(" PLAIN ")) {
                byte[] token = new byte[u.length + p.length + 2];
                System.arraycopy(u, 0, token, 1, u.length);
                System.arraycopy(p, 0, token, u.length + 2, p.length);
                secret(s, "AUTH PLAIN ", token, 235);
                Arrays.fill(token, (byte) 0);
            } else if (mechanisms.contains(" LOGIN ")) {
                command(s, "AUTH LOGIN", 334);
                secret(s, "", u, 334);
                secret(s, "", p, 235);
            } else {
                throw new IOException("SMTP server offers neither AUTH PLAIN nor AUTH LOGIN:" + mechanisms);
            }
        } finally {
            Arrays.fill(p, (byte) 0);
        }
    }

    /** Sends a command whose argument is a credential: base64 on the wire, *** in the trace. */
    private void secret(Socket s, String prefix, byte[] value, int expected) throws IOException {
        trace.accept("C: " + prefix + "***");
        write(s, prefix + Base64.getEncoder().encodeToString(value));
        expect(s, expected);
    }

    private List<String> command(Socket s, String line, int... expected) throws IOException {
        trace.accept("C: " + line);
        write(s, line);
        return expect(s, expected);
    }

    private static void write(Socket s, String line) throws IOException {
        OutputStream out = s.getOutputStream();
        out.write((line + "\r\n").getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    /** Reads one (possibly multi-line) reply and fails unless its code is one of the expected ones. */
    private List<String> expect(Socket s, int... expected) throws IOException {
        List<String> lines = new ArrayList<>();
        InputStream in = s.getInputStream();
        while (true) {
            String line = readLine(in);
            trace.accept("S: " + line);
            lines.add(line);
            if (line.length() < 3 || lines.size() > MAX_REPLY_LINES) {
                throw new IOException("malformed SMTP reply from " + host);
            }
            if (line.length() == 3 || line.charAt(3) != '-') {
                break;
            }
        }
        String last = lines.get(lines.size() - 1);
        for (int code : expected) {
            if (last.startsWith(String.valueOf(code))) {
                return lines;
            }
        }
        throw new IOException("SMTP server " + host + " answered: " + last);
    }

    /** Reads one CRLF-terminated line byte by byte (replies are short), with a length cap. */
    private static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        while (true) {
            int b = in.read();
            if (b < 0) {
                throw new IOException("SMTP server closed the connection");
            }
            if (b == '\n') {
                return sb.toString();
            }
            if (b != '\r') {
                sb.append((char) b);
            }
            if (sb.length() > MAX_REPLY_LINE) {
                throw new IOException("SMTP reply line too long");
            }
        }
    }

    /**
     * Sends the message after DATA: a line that starts with a dot gets a second dot
     * (dot-stuffing, RFC 5321 4.5.2) and the message ends with a line holding one dot.
     */
    private static void writeData(OutputStream out, byte[] message) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(message.length + 64);
        boolean lineStart = true;
        for (int i = 0; i < message.length; i++) {
            byte b = message[i];
            boolean crlf = b == '\r' && i + 1 < message.length && message[i + 1] == '\n';
            if ((b == '\r' || b == '\n') && !crlf) {
                // A bare CR or LF could end the message early on some servers (SMTP smuggling).
                throw new IOException("message contains a bare CR or LF");
            }
            if (lineStart && b == '.') {
                buf.write('.');
            }
            buf.write(b);
            lineStart = false;
            if (crlf) {
                buf.write('\n');
                i++;
                lineStart = true;
            }
        }
        if (!lineStart) {
            buf.write('\r');
            buf.write('\n');
        }
        buf.write('.');
        buf.write('\r');
        buf.write('\n');
        buf.writeTo(out);
        out.flush();
    }

    /**
     * Builds the complete RFC 5322 message: multipart/mixed with a UTF-8 text part
     * (quoted-printable) and the attachment (base64, 76-character lines). Every line ends in
     * CRLF. Non-ASCII subjects and file names are encoded as RFC 2047 words. Used by
     * {@link #send} and, for {@code --dry-run}, written to an .eml file as it is.
     *
     * @throws IllegalArgumentException if an address is not a plain address or a header
     *                                  value contains CR, LF or another control character
     */
    public static byte[] buildMessage(String from, String to, String subject, String body,
            String attachmentName, byte[] attachment, ZonedDateTime date) {
        String sender = address("from", from);
        String name = headerValue("attachment name", attachmentName).replace('"', '_').replace('\\', '_');
        String boundary = "=_smartcity_" + UUID.randomUUID().toString().replace("-", "");
        String domain = sender.substring(sender.indexOf('@') + 1);
        StringBuilder m = new StringBuilder();
        m.append("Date: ").append(RFC5322_DATE.format(date)).append("\r\n");
        m.append("From: <").append(sender).append(">\r\n");
        m.append("To: <").append(address("to", to)).append(">\r\n");
        m.append("Subject: ").append(encodeWords(headerValue("subject", subject), 9)).append("\r\n");
        m.append("Message-ID: <").append(UUID.randomUUID()).append('@').append(domain).append(">\r\n");
        m.append("MIME-Version: 1.0\r\n");
        m.append("Content-Type: multipart/mixed;\r\n boundary=\"").append(boundary).append("\"\r\n\r\n");
        m.append("This is a multi-part message in MIME format.\r\n");
        m.append("--").append(boundary).append("\r\n");
        m.append("Content-Type: text/plain; charset=UTF-8\r\n");
        m.append("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
        m.append(quotedPrintable(body));
        m.append("--").append(boundary).append("\r\n");
        m.append("Content-Type: application/octet-stream;\r\n name=\"").append(encodeWords(name, 7)).append("\"\r\n");
        m.append("Content-Transfer-Encoding: base64\r\n");
        m.append("Content-Disposition: attachment;\r\n filename*=UTF-8''").append(percentEncode(name)).append("\r\n\r\n");
        m.append(Base64.getMimeEncoder(76, new byte[] {'\r', '\n'}).encodeToString(attachment)).append("\r\n");
        m.append("--").append(boundary).append("--\r\n");
        return m.toString().getBytes(StandardCharsets.US_ASCII);
    }

    /** Returns the value unless it is null or contains a control character (CR and LF included). */
    static String headerValue(String what, String value) {
        if (value == null) {
            throw new IllegalArgumentException(what + " is missing");
        }
        if (value.chars().anyMatch(c -> c < 0x20 || c == 0x7F || c == 0x85 || c == 0x2028 || c == 0x2029)) {
            throw new IllegalArgumentException(what + " contains a line break or control character");
        }
        return value;
    }

    /** Accepts only a bare ASCII address "local@domain" without spaces, brackets, quotes or separators. */
    static String address(String what, String value) {
        headerValue(what, value);
        if (!value.matches("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}")) {
            throw new IllegalArgumentException(what + " is not a plain e-mail address");
        }
        return value;
    }

    /**
     * RFC 2047: printable ASCII is returned as it is, folded at spaces when it is long; anything
     * else becomes "=?UTF-8?B?...?=" words of at most 75 characters, folded with CRLF and a space.
     * {@code used} is the number of characters already on the header's first line.
     */
    static String encodeWords(String value, int used) {
        boolean ascii = value.chars().allMatch(c -> c >= 0x20 && c < 0x7F);
        if (ascii && !value.contains("=?")) {
            // Plain ASCII stays readable; long values are folded at spaces (RFC 5322 2.2.3).
            StringBuilder folded = new StringBuilder();
            int width = used;
            for (String word : value.split("(?= )")) {
                if (width + word.length() > 78 && word.startsWith(" ") && width > 1) {
                    folded.append("\r\n");
                    width = 0;
                }
                folded.append(word);
                width += word.length();
            }
            return folded.toString();
        }
        StringBuilder out = new StringBuilder();
        ByteArrayOutputStream chunk = new ByteArrayOutputStream();
        for (int i = 0; i < value.length();) {
            int cp = value.codePointAt(i);
            byte[] bytes = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
            if (chunk.size() + bytes.length > 39) { // 39 bytes -> 52 base64 chars + 12 of framing: fits any line
                appendWord(out, chunk);
            }
            chunk.writeBytes(bytes);
            i += Character.charCount(cp);
        }
        appendWord(out, chunk);
        return out.toString();
    }

    private static void appendWord(StringBuilder out, ByteArrayOutputStream chunk) {
        if (chunk.size() > 0) {
            out.append(out.length() == 0 ? "" : "\r\n ").append("=?UTF-8?B?")
                    .append(Base64.getEncoder().encodeToString(chunk.toByteArray())).append("?=");
            chunk.reset();
        }
    }

    /** RFC 2231 / RFC 5987 percent-encoding of a parameter value in UTF-8. */
    private static String percentEncode(String value) {
        StringBuilder sb = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xFF;
            if (c < 0x80 && (Character.isLetterOrDigit(c) || c == '.' || c == '_' || c == '-')) {
                sb.append((char) c);
            } else {
                sb.append('%').append(String.format(Locale.ROOT, "%02X", c));
            }
        }
        return sb.toString();
    }

    /** Quoted-printable (RFC 2045) text in UTF-8: lines of at most 76 characters, each ending in CRLF. */
    static String quotedPrintable(String text) {
        StringBuilder out = new StringBuilder();
        for (String line : text.split("\r\n|\r|\n", -1)) {
            byte[] bytes = line.getBytes(StandardCharsets.UTF_8);
            int width = 0;
            for (int i = 0; i < bytes.length; i++) {
                int c = bytes[i] & 0xFF;
                boolean last = i == bytes.length - 1;
                boolean literal = c >= 0x21 && c <= 0x7E && c != '=' || (c == ' ' || c == '\t') && !last;
                String piece = literal ? String.valueOf((char) c) : String.format(Locale.ROOT, "=%02X", c);
                if (width + piece.length() > 75) {
                    out.append("=\r\n"); // soft line break
                    width = 0;
                }
                out.append(piece);
                width += piece.length();
            }
            out.append("\r\n");
        }
        return out.toString();
    }

    private static byte[] utf8(char[] chars) {
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] bytes = new byte[bb.remaining()];
        bb.get(bytes);
        if (bb.hasArray()) {
            Arrays.fill(bb.array(), (byte) 0);
        }
        return bytes;
    }
}
