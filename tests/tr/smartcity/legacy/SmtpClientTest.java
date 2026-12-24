package tr.smartcity.legacy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;
import tr.smartcity.testkit.TestPki;

/** Tests SmtpClient against an in-test TLS SMTP server: dialogue, AUTH, MIME, dot-stuffing, validation. */
public final class SmtpClientTest implements Suite {
    private static final String FROM = "student@example.com";
    private static final String TO = "inbox@example.org";
    private static final String PASSWORD = "s3cret pass-ş";

    @Override
    public void run(T t) throws Exception {
        TestPki pki = TestPki.shared();
        char[] pw = pki.password();
        SSLContext serverCtx = TlsContexts.server(pki.serverStore(), pw, pki.trustStore(), pw);
        SSLContext trusting = TlsContexts.client(null, null, pki.trustStore(), pw);
        Path dir = Files.createTempDirectory("smtp-test");
        // Bytes of every kind, lines that start with dots, no final newline.
        byte[] content = new byte[3000];
        for (int i = 0; i < content.length; i++) {
            content[i] = (byte) (i * 7);
        }
        byte[] head = ".\r\n..two\r\nAhmet;Yılmaz;100\r\n".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(head, 0, content, 0, head.length);
        Path file = Files.write(dir.resolve("BANKA_20261224_181530.txt"), content);
        String body = "first line\n.\n.leading dot\nTurkish: ğüşıöç İ\n" + "x".repeat(200) + "\nlast = line";

        t.test("implicit TLS, AUTH PLAIN: full dialogue and a well-formed message", () -> {
            try (SmtpStub stub = new SmtpStub(serverCtx, false, "AUTH LOGIN PLAIN")) {
                List<String> trace = new ArrayList<>();
                client(stub, trusting).trace(trace::add).send(FROM, TO, "DigiBank export", body, file);
                String plain = Base64.getEncoder().encodeToString(("\0" + FROM + "\0" + PASSWORD).getBytes(StandardCharsets.UTF_8));
                T.eq(List.of("EHLO [127.0.0.1]", "AUTH PLAIN " + plain, "MAIL FROM:<" + FROM + ">",
                        "RCPT TO:<" + TO + ">", "DATA", "QUIT"), List.copyOf(stub.lines));
                String msg = stub.message();
                T.check(msg.contains("\r\nSubject: DigiBank export\r\n"), "subject");
                T.check(msg.contains("From: <" + FROM + ">\r\nTo: <" + TO + ">\r\n"), "from and to");
                T.check(msg.contains("MIME-Version: 1.0\r\nContent-Type: multipart/mixed;\r\n boundary=\""), "mime");
                T.check(msg.startsWith("Date: "), "date first");
                T.check(Arrays.equals(content, attachment(msg)), "decoded attachment differs from the file");
                String b64 = parts(msg)[2];
                for (String l : b64.substring(b64.indexOf("\r\n\r\n") + 4).split("\r\n")) {
                    T.check(l.length() <= 76, "base64 line longer than 76");
                }
                T.eq(body.replace("\n", "\r\n") + "\r\n", textPart(msg));
                for (String l : stub.rawData) {
                    T.check(l.length() <= 78, "line longer than 78: " + l);
                    T.check(!l.contains("\r") && !l.contains("\n"), "bare CR or LF on the wire");
                    T.check(l.chars().allMatch(c -> c < 0x7F), "non-ASCII byte on the wire");
                }
                String all = String.join("\n", trace);
                T.check(all.contains("C: AUTH PLAIN ***") && !all.contains(plain) && !all.contains(PASSWORD),
                        "trace must mask the credentials");
                T.check(stub.error == null, "stub error " + stub.error);
            }
        });

        t.test("dot-stuffing: lines starting with a dot are doubled on the wire", () -> {
            try (SmtpStub stub = new SmtpStub(serverCtx, false, "AUTH PLAIN")) {
                client(stub, trusting).send(FROM, TO, "dots", body, file);
                T.check(stub.rawData.contains(".."), "a line holding one dot must be sent as two dots");
                T.check(stub.rawData.contains("..leading dot"), "leading dot not stuffed");
                T.check(stub.rawData.stream().noneMatch(l -> l.startsWith(".") && !l.startsWith("..")), "unstuffed line");
                T.check(Arrays.equals(content, attachment(stub.message())), "attachment");
            }
        });

        t.test("STARTTLS with AUTH LOGIN: EHLO again after the upgrade, credentials only inside TLS", () -> {
            try (SmtpStub stub = new SmtpStub(serverCtx, true, "AUTH LOGIN")) {
                client(stub, trusting).startTls(true).send(FROM, TO, "starttls", "hello", file);
                Base64.Encoder b64 = Base64.getEncoder();
                T.eq(List.of("EHLO [127.0.0.1]", "STARTTLS", "EHLO [127.0.0.1]", "AUTH LOGIN",
                        b64.encodeToString(FROM.getBytes(StandardCharsets.UTF_8)),
                        b64.encodeToString(PASSWORD.getBytes(StandardCharsets.UTF_8)),
                        "MAIL FROM:<" + FROM + ">", "RCPT TO:<" + TO + ">", "DATA", "QUIT"), List.copyOf(stub.lines));
                T.check(Arrays.equals(content, attachment(stub.message())), "attachment");
            }
        });

        t.test("port 587 selects STARTTLS, other ports implicit TLS", () -> {
            T.eq("STARTTLS", new SmtpClient("smtp.example.com", 587, "u", new char[0]).mode());
            T.eq("implicit TLS", new SmtpClient("smtp.example.com", 465, "u", new char[0]).mode());
        });

        t.test("a server without a known AUTH mechanism is refused and the password stays unsent", () -> {
            try (SmtpStub stub = new SmtpStub(serverCtx, false, "AUTH CRAM-MD5")) {
                IOException e = T.throwsEx(IOException.class, () -> client(stub, trusting).send(FROM, TO, "s", "b", file));
                T.check(e.getMessage().contains("neither AUTH PLAIN nor AUTH LOGIN"), e.getMessage());
                T.eq(List.of("EHLO [127.0.0.1]"), List.copyOf(stub.lines));
            }
        });

        t.test("non-ASCII subject and file name are RFC 2047 encoded and decode back", () -> {
            String subject = "DigiBank dışa aktarım: müşteri kayıtları güncellendi, Şubat İstanbul şubesi " + "ö".repeat(40);
            String msg = new String(SmtpClient.buildMessage(FROM, TO, subject, "b", "MÜŞTERİ kayıt.txt",
                    content, ZonedDateTime.now()), StandardCharsets.US_ASCII);
            String header = msg.substring(msg.indexOf("Subject: ") + 9, msg.indexOf("\r\nMessage-ID"));
            StringBuilder decoded = new StringBuilder();
            for (String word : header.split("\r\n ")) {
                T.check(word.length() <= 75 && word.startsWith("=?UTF-8?B?") && word.endsWith("?="), "bad word " + word);
                decoded.append(new String(Base64.getDecoder().decode(word.substring(10, word.length() - 2)), StandardCharsets.UTF_8));
            }
            T.eq(subject, decoded.toString());
            String name = Base64.getEncoder().encodeToString("MÜŞTERİ kayıt.txt".getBytes(StandardCharsets.UTF_8));
            T.check(msg.contains("name=\"=?UTF-8?B?" + name + "?=\""), "encoded name");
            T.check(msg.contains("filename*=UTF-8''M%C3%9C%C5%9ETER%C4%B0%20kay%C4%B1t.txt"), "RFC 2231 file name");
            T.check(Arrays.equals(content, attachment(msg)), "attachment");
        });

        t.test("a long ASCII subject is folded at a space, not encoded", () -> {
            String subject = "[DigiBank] BANKA_20261224_181530.txt (3261 bytes, 3 records) modified "
                    + "2026-12-24 18:15:29.000 +03:00 [Europe/Istanbul] sent 2026-12-24 18:15:30.512 +03:00 [Europe/Istanbul]";
            String msg = new String(SmtpClient.buildMessage(FROM, TO, subject, "b", "a.txt", content,
                    ZonedDateTime.now()), StandardCharsets.US_ASCII);
            String header = msg.substring(msg.indexOf("Subject: "), msg.indexOf("\r\nMessage-ID"));
            T.eq("Subject: " + subject, header.replace("\r\n ", " "));
            for (String l : header.split("\r\n")) {
                T.check(l.length() <= 78, "header line too long: " + l);
            }
        });

        t.test("header injection: CR or LF in subject, addresses or file name is rejected", () -> {
            ZonedDateTime now = ZonedDateTime.now();
            T.throwsEx(IllegalArgumentException.class, () -> SmtpClient.buildMessage(FROM, TO,
                    "hi\r\nBcc: thief@evil.example", "b", "a.txt", content, now));
            T.throwsEx(IllegalArgumentException.class, () -> SmtpClient.buildMessage(FROM, TO, "hi\nX: y", "b", "a.txt", content, now));
            T.throwsEx(IllegalArgumentException.class, () -> SmtpClient.buildMessage(FROM, TO, "hi", "b",
                    "a.txt\r\nContent-Type: text/html", content, now));
            T.throwsEx(IllegalArgumentException.class, () -> SmtpClient.buildMessage(FROM,
                    TO + ">\r\nRCPT TO:<thief@evil.example", "hi", "b", "a.txt", content, now));
            T.throwsEx(IllegalArgumentException.class, () -> SmtpClient.buildMessage(
                    "a@b.example, thief@evil.example", TO, "hi", "b", "a.txt", content, now));
            T.throwsEx(IllegalArgumentException.class, () -> new SmtpClient("smtp.example.com\r\nx", 465, "u", new char[0]));
            // Nothing reaches the server when the subject is hostile.
            try (SmtpStub stub = new SmtpStub(serverCtx, false, "AUTH PLAIN")) {
                T.throwsEx(IllegalArgumentException.class, () -> client(stub, trusting)
                        .send(FROM, TO, "hi\r\nBcc: thief@evil.example", "b", file));
                T.eq(0, stub.lines.size());
            }
        });

        t.test("default validation rejects a certificate of an unknown CA, before any SMTP command", () -> {
            try (SmtpStub stub = new SmtpStub(serverCtx, false, "AUTH PLAIN")) {
                SmtpClient c = new SmtpClient("localhost", stub.port(), FROM, PASSWORD.toCharArray()).timeoutMs(5000);
                T.throwsEx(SSLException.class, () -> c.send(FROM, TO, "s", "b", file));
                T.eq(0, stub.lines.size());
            }
        });

        t.test("a trusted certificate for another host name is rejected", () -> {
            SSLContext other = TlsContexts.server(pki.serverStore("mail.other.example", "dns:mail.other.example"),
                    pw, pki.trustStore(), pw);
            try (SmtpStub stub = new SmtpStub(other, false, "AUTH PLAIN")) {
                T.throwsEx(SSLException.class, () -> client(stub, trusting).send(FROM, TO, "s", "b", file));
                T.eq(0, stub.lines.size());
            }
        });

        t.test("without a user no AUTH command is sent", () -> {
            try (SmtpStub stub = new SmtpStub(serverCtx, false, "AUTH PLAIN")) {
                SmtpClient c = new SmtpClient("localhost", stub.port(), null, null).sslContext(trusting);
                c.send(FROM, TO, "no auth", "b", file); // no user: no AUTH at all
                T.check(stub.lines.stream().noneMatch(l -> l.startsWith("AUTH")), "AUTH sent without a user");
            }
        });
    }

    private static SmtpClient client(SmtpStub stub, SSLContext ctx) {
        return new SmtpClient("localhost", stub.port(), FROM, PASSWORD.toCharArray()).sslContext(ctx).timeoutMs(5000);
    }

    /** The parts between the boundary lines: [0] preamble, [1] text part, [2] attachment part. */
    static String[] parts(String message) {
        int b = message.indexOf("boundary=\"") + 10;
        String boundary = message.substring(b, message.indexOf('"', b));
        String[] parts = message.split("\r\n--" + boundary + "(--)?\r\n");
        T.eq(3, parts.length);
        return parts;
    }

    /** Decodes the base64 attachment of a message built by SmtpClient. */
    static byte[] attachment(String message) {
        String part = parts(message)[2];
        T.check(part.contains("Content-Transfer-Encoding: base64"), "attachment encoding");
        T.check(part.contains("Content-Disposition: attachment;"), "disposition");
        return Base64.getMimeDecoder().decode(part.substring(part.indexOf("\r\n\r\n") + 4));
    }

    /** Decodes the quoted-printable text part. */
    static String textPart(String message) {
        String part = parts(message)[1];
        T.check(part.startsWith("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable"), part);
        String qp = part.substring(part.indexOf("\r\n\r\n") + 4).replace("=\r\n", "") + "\r\n";
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < qp.length(); i++) {
            char c = qp.charAt(i);
            if (c == '=') {
                out.write(Integer.parseInt(qp.substring(i + 1, i + 3), 16));
                i += 2;
            } else {
                out.write(c);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}
