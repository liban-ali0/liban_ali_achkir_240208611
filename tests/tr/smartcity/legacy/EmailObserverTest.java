package tr.smartcity.legacy;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the export copy, the tolerant record reader, EmailObserver and the whole pipeline in dry-run mode. */
public final class EmailObserverTest implements Suite {
    @Override
    public void run(T t) throws Exception {
        ZoneId istanbul = ZoneId.of("Europe/Istanbul");

        t.test("export copy is named <NAME>_yyyyMMdd_HHmmss.txt and never overwrites", () -> {
            Path dir = Files.createTempDirectory("legacy-export");
            Path src = Files.writeString(dir.resolve("banka.txt"), "a;b;c\r\n");
            Clock clock = Clock.fixed(Instant.parse("2026-12-24T15:15:30Z"), istanbul);
            TimestampedExport ex = new TimestampedExport(dir.resolve("out"), clock);
            Path first = ex.export(src);
            Path second = ex.export(src);
            T.eq("BANKA_20261224_181530.txt", first.getFileName().toString());
            T.eq("BANKA_20261224_181530_2.txt", second.getFileName().toString());
            T.eq("a;b;c\r\n", Files.readString(first));
        });

        t.test("record reader: text lines are counted without blank ones, charset guessed", () -> {
            LegacyRecords.Summary utf8 = LegacyRecords.summarise("Ayşe;Gül;10\r\n\r\nAli;Kaya;20\n".getBytes(StandardCharsets.UTF_8));
            T.eq(2, utf8.records());
            T.eq(StandardCharsets.UTF_8, utf8.charset());
            T.eq(List.of("Ayşe;Gül;10", "Ali;Kaya;20"), utf8.preview());
            String turkish = "Şükrü Çağlayan İğdır\r\nIşık Öztürk\r\n";
            for (String cs : List.of("IBM857", "windows-1254")) {
                LegacyRecords.Summary s = LegacyRecords.summarise(turkish.getBytes(Charset.forName(cs)));
                T.eq(Charset.forName(cs), s.charset());
                T.eq(List.of("Şükrü Çağlayan İğdır", "Işık Öztürk"), s.preview());
            }
            T.eq(0, LegacyRecords.summarise(new byte[0]).records());
            byte[] junk = new byte[5000];
            new java.util.Random(1).nextBytes(junk);
            T.check(LegacyRecords.summarise(junk).preview().size() <= LegacyRecords.PREVIEW_LINES, "junk must not fail");
        });

        t.test("record reader: a file of 1087-byte Pascal records is read field by field", () -> {
            byte[] file = new byte[2 * LegacyRecords.RECORD_BYTES];
            Arrays.fill(file, (byte) 0x20);
            String[][] rows = {{"AHMET", "YILMAZ", "24\\12\\2026", "1500", "34", "KADIKÖY"},
                               {"AYŞE", "ÇELİK", "24\\12\\2026", "900", "06", "ÇANKAYA"}};
            int[] at = {0, 31, 62, 318, 574, 830};
            for (int r = 0; r < rows.length; r++) {
                for (int f = 0; f < at.length; f++) {
                    byte[] v = rows[r][f].getBytes(Charset.forName("IBM857"));
                    int p = r * LegacyRecords.RECORD_BYTES + at[f];
                    file[p] = (byte) v.length; // Pascal short string: length byte, then the characters
                    System.arraycopy(v, 0, file, p + 1, v.length);
                }
            }
            LegacyRecords.Summary s = LegacyRecords.summarise(file);
            T.eq("fixed 1087-byte records", s.layout());
            T.eq(2, s.records());
            T.eq(List.of("AHMET | YILMAZ | 24\\12\\2026 | 1500 | 34 | KADIKÖY",
                    "AYŞE | ÇELİK | 24\\12\\2026 | 900 | 06 | ÇANKAYA"), s.preview());
        });

        t.test("EmailObserver: subject and body carry name, size, records, both times with zone", () -> {
            Path dir = Files.createTempDirectory("legacy-mail");
            Path src = Files.writeString(dir.resolve("BANKA.TXT"), "Ali;Kaya;100\r\nVeli;Demir;250\r\n");
            List<String[]> sent = new ArrayList<>();
            ByteArrayOutputStream log = new ByteArrayOutputStream();
            EmailObserver o = new EmailObserver(new TimestampedExport(dir.resolve("out")),
                    (from, to, subject, body, att) -> sent.add(new String[] {from, to, subject, body, att.toString()}),
                    "me@example.com", "me@example.com", istanbul, new PrintStream(log, true, StandardCharsets.UTF_8));
            long modified = Instant.parse("2026-12-24T15:15:29.250Z").toEpochMilli();
            o.onFile(src, modified);
            T.eq(1, sent.size());
            String subject = sent.get(0)[2];
            String body = sent.get(0)[3];
            Path att = Path.of(sent.get(0)[4]);
            T.check(att.getFileName().toString().matches("BANKA_\\d{8}_\\d{6}\\.txt"), att.toString());
            T.eq(Files.readString(src), Files.readString(att));
            String when = "2026-12-24 18:15:29.250 +03:00 [Europe/Istanbul]";
            T.check(subject.startsWith("[DigiBank] " + att.getFileName() + " (30 bytes, 2 records) modified " + when + " sent 20"), subject);
            T.check(subject.endsWith("+03:00 [Europe/Istanbul]"), subject);
            T.check(body.contains("File modified : " + when), body);
            T.check(body.matches("(?s).*Mail sent     : \\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\.\\d{3} \\+03:00 \\[Europe/Istanbul\\].*"), body);
            T.check(body.contains("Size          : 30 bytes") && body.contains("Records       : 2 (read as text lines"), body);
            T.check(body.contains("  Ali;Kaya;100\n  Veli;Demir;250\n"), body);
            T.check(log.toString(StandardCharsets.UTF_8).contains("MAILED  " + att.getFileName()), "log line");
        });

        t.test("EmailObserver: a failing transport is reported and does not throw", () -> {
            Path dir = Files.createTempDirectory("legacy-mail");
            Path src = Files.writeString(dir.resolve("BANKA.TXT"), "x");
            ByteArrayOutputStream log = new ByteArrayOutputStream();
            EmailObserver o = new EmailObserver(new TimestampedExport(dir.resolve("out")),
                    (from, to, subject, body, att) -> {
                        throw new java.io.IOException("SMTP server answered: 535 bad credentials");
                    }, "me@example.com", "me@example.com", istanbul, new PrintStream(log, true, StandardCharsets.UTF_8));
            o.onFile(src, 0);
            o.onFile(dir.resolve("missing.txt"), 0);
            String out = log.toString(StandardCharsets.UTF_8);
            T.check(out.contains("MAIL FAILED") && out.contains("535 bad credentials"), out);
        });

        t.test("end to end dry run: changed file -> time-stamped export -> .eml with the attachment", () -> {
            Path watched = Files.createTempDirectory("legacy-c-drive");
            Path exportDir = Files.createTempDirectory("legacy-e2e").resolve("export");
            ByteArrayOutputStream console = new ByteArrayOutputStream();
            Map<String, String> env = Map.of("LEGACY_DIR", watched.toString(), "EXPORT_DIR", exportDir.toString(),
                    "MAIL_TO", "student@example.com", "SMTP_PASS", "never-printed-secret");
            byte[] data = "AHMET;YILMAZ;1500;34;KADIKOY;24\\12\\2026\r\nAYSE;CELIK;900;06;CANKAYA;24\\12\\2026\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            LegacyMain.Running run = LegacyMain.start(env, new String[] {"--dry-run"},
                    new PrintStream(console, true, StandardCharsets.UTF_8));
            try {
                Files.write(watched.resolve("BANKA.TXT"), data);
                Path eml = awaitFile(exportDir, ".eml");
                String name = eml.getFileName().toString();
                T.check(name.matches("BANKA_\\d{8}_\\d{6}\\.txt\\.eml"), name);
                Path copy = exportDir.resolve(name.substring(0, name.length() - 4));
                T.check(Arrays.equals(data, Files.readAllBytes(copy)), "export copy differs");
                String msg = Files.readString(eml, StandardCharsets.US_ASCII);
                T.check(Arrays.equals(data, SmtpClientTest.attachment(msg)), "attachment differs");
                T.check(msg.contains("To: <student@example.com>"), "recipient");
                T.check(msg.contains("filename*=UTF-8''" + copy.getFileName()), "attachment name");
                T.check(SmtpClientTest.textPart(msg).contains("Records       : 2"), "body");
                long deadline = System.currentTimeMillis() + 2000;
                while (!console.toString(StandardCharsets.UTF_8).contains("MAILED") && System.currentTimeMillis() < deadline) {
                    Thread.sleep(20);
                }
            } finally {
                run.close();
            }
            String out = console.toString(StandardCharsets.UTF_8);
            T.check(out.contains("watching  : " + watched.toRealPath()) && out.contains("DRY RUN"), out);
            T.check(out.contains("CHANGED " + watched.toRealPath().resolve("BANKA.TXT")) && out.contains("MAILED  BANKA_"), out);
            T.check(!out.contains("never-printed-secret"), "the password must never be printed");
        });

        t.test("a symlink BANKA.TXT to a secret outside the directory: no notification, no export, no mail", () -> {
            Path outside = Files.createTempDirectory("legacy-secret");
            Path secret = Files.writeString(outside.resolve("id_ed25519"), "PRIVATE KEY MATERIAL\n");
            Path watched = Files.createTempDirectory("legacy-c-drive");
            Path exportDir = Files.createTempDirectory("legacy-sym").resolve("export");
            Files.createSymbolicLink(watched.resolve("BANKA.TXT"), secret);
            List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
            List<String> mails = new java.util.concurrent.CopyOnWriteArrayList<>();
            ByteArrayOutputStream log = new ByteArrayOutputStream();
            TimestampedExport export = new TimestampedExport(exportDir);
            EmailObserver mail = new EmailObserver(export, (from, to, subject, body, att) -> mails.add(subject),
                    "me@example.com", "me@example.com", istanbul, new PrintStream(log, true, StandardCharsets.UTF_8));
            LegacyFileWatcher w = new LegacyFileWatcher(watched, "*.txt", 100, true);
            w.subscribe((file, modified) -> seen.add(file.getFileName().toString()));
            w.subscribe(mail);
            w.start();
            try {
                Files.writeString(secret, "PRIVATE KEY MATERIAL, CHANGED\n"); // a change behind the link
                Files.writeString(watched.resolve("LISTE.TXT"), "regular file\r\n");
                long end = System.currentTimeMillis() + 5000;
                while (!seen.contains("LISTE.TXT") && System.currentTimeMillis() < end) {
                    Thread.sleep(20);
                }
                Thread.sleep(1500);
                T.eq(List.of("LISTE.TXT"), List.copyOf(seen)); // the regular file still works
                T.eq(1, mails.size());
            } finally {
                w.stop();
            }
            // Even when handed the link directly (the name was swapped after the check) nothing leaves.
            T.throwsEx(java.io.IOException.class, () -> export.export(watched.resolve("BANKA.TXT")));
            mail.onFile(watched.resolve("BANKA.TXT"), 0);
            T.eq(1, mails.size());
            try (Stream<Path> s = Files.list(exportDir)) {
                for (Path p : s.toList()) {
                    T.check(!Files.readString(p).contains("PRIVATE KEY"), "secret exported to " + p);
                }
            }
            // A file reached through a linked directory is refused as well, and so is an oversized file.
            Path linkDir = Files.createSymbolicLink(watched.resolve("sub"), outside);
            T.throwsEx(java.io.IOException.class, () -> export.export(linkDir.resolve("id_ed25519")));
            Path big = Files.write(watched.resolve("BIG.TXT"), new byte[(int) TimestampedExport.MAX_BYTES + 1]);
            T.throwsEx(java.io.IOException.class, () -> export.export(big));
        });

        t.test("a hard link BANKA.TXT to a file outside the directory: no notification and no export", () -> {
            Path base = Files.createTempDirectory("legacy-hard");
            Path secret = Files.writeString(Files.createDirectory(base.resolve("outside")).resolve("id_ed25519"), "PRIVATE KEY MATERIAL\n");
            Path watched = Files.createDirectory(base.resolve("c"));
            Path link = Files.createLink(watched.resolve("BANKA.TXT"), secret);
            TimestampedExport export = new TimestampedExport(base.resolve("export"));
            List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
            LegacyFileWatcher w = new LegacyFileWatcher(watched, "*.txt", 100, true);
            w.subscribe((file, modified) -> seen.add(file.getFileName().toString()));
            w.start();
            try {
                Files.writeString(secret, "PRIVATE KEY MATERIAL, CHANGED\n");
                Files.writeString(watched.resolve("LISTE.TXT"), "regular file\r\n");
                Thread.sleep(1800);
                T.eq(List.of("LISTE.TXT"), List.copyOf(seen));
                T.throwsEx(java.io.IOException.class, () -> w.read(link));
                T.eq("regular file\r\n", new String(w.read(watched.resolve("LISTE.TXT")), StandardCharsets.US_ASCII));
            } finally {
                w.stop();
            }
            T.throwsEx(java.io.IOException.class, () -> export.export(link));
            T.check(!Files.exists(base.resolve("export")), "nothing may be exported");
        });

        t.test("watched directory replaced by a link to another directory after start: nothing is exported from there", () -> {
            Path base = Files.createTempDirectory("legacy-swap");
            Path watched = Files.createDirectory(base.resolve("c"));
            Files.writeString(watched.resolve("BANKA.TXT"), "legacy data\r\n");
            Path other = Files.createDirectory(base.resolve("private"));
            Files.writeString(other.resolve("BANKA.TXT"), "OTHER SECRET\r\n");
            List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
            LegacyFileWatcher w = new LegacyFileWatcher(watched, "*.txt", 100, false);
            TimestampedExport export = new TimestampedExport(base.resolve("export"), Clock.systemDefaultZone(), w::read);
            w.subscribe((file, modified) -> {
                seen.add(file.toString());
                try {
                    export.export(file);
                } catch (java.io.IOException e) {
                    seen.add("refused");
                }
            });
            w.start();
            try {
                Files.move(watched, base.resolve("c.old"));
                Files.createSymbolicLink(watched, other);
                Files.writeString(other.resolve("BANKA.TXT"), "OTHER SECRET, CHANGED\r\n");
                Files.writeString(other.resolve("NEW.TXT"), "OTHER SECRET TOO\r\n");
                Thread.sleep(1800);
                T.throwsEx(java.io.IOException.class, () -> export.export(watched.resolve("BANKA.TXT")));
                T.throwsEx(java.io.IOException.class, () -> w.read(watched.resolve("NEW.TXT")));
            } finally {
                w.stop();
            }
            T.eq(List.of(), List.copyOf(seen));
            T.check(!Files.exists(base.resolve("export")), "nothing may be exported");
        });

        t.test("export directory is rwx------, export copy and dry-run .eml are rw-------", () -> {
            Path dir = Files.createTempDirectory("legacy-perm");
            Path src = Files.writeString(dir.resolve("BANKA.TXT"), "Ali;Kaya;100\r\n");
            Path exportDir = dir.resolve("deep").resolve("export");
            Path copy = new TimestampedExport(exportDir).export(src);
            EmailObserver.emlFile(exportDir).deliver("a@example.com", "b@example.com", "s", "b", copy);
            Path eml = exportDir.resolve(copy.getFileName() + ".eml");
            T.eq("rwx------", perms(exportDir));
            T.eq("rw-------", perms(copy));
            T.eq("rw-------", perms(eml));
            T.check(Files.size(eml) > 0, "eml written");
            // LegacyMain tightens a directory that already exists with wider permissions.
            Path wide = Files.createDirectory(dir.resolve("wide"));
            Files.setPosixFilePermissions(wide, java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-xr-x"));
            PrintStream sink = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
            LegacyMain.start(Map.of("LEGACY_DIR", dir.toString(), "EXPORT_DIR", wide.toString()),
                    new String[] {"--dry-run"}, sink).close();
            T.eq("rwx------", perms(wide));
        });

        t.test("LegacyMain refuses missing settings and an export directory equal to the watched one", () -> {
            Path dir = Files.createTempDirectory("legacy-cfg");
            PrintStream sink = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
            String d = dir.toString();
            T.check(T.throwsEx(IllegalArgumentException.class, () -> LegacyMain.start(Map.of(), new String[0], sink))
                    .getMessage().contains("LEGACY_DIR"), "LEGACY_DIR");
            T.check(T.throwsEx(IllegalArgumentException.class, () -> LegacyMain.start(
                    Map.of("LEGACY_DIR", d, "EXPORT_DIR", d + "/x", "SMTP_HOST", "smtp.example.com", "SMTP_USER", "u@example.com"),
                    new String[0], sink)).getMessage().contains("SMTP_PASS"), "SMTP_PASS");
            T.throwsEx(IllegalArgumentException.class, () -> LegacyMain.start(
                    Map.of("LEGACY_DIR", d, "EXPORT_DIR", d), new String[] {"--dry-run"}, sink));
            T.throwsEx(IllegalArgumentException.class, () -> LegacyMain.start(
                    Map.of("LEGACY_DIR", d, "EXPORT_DIR", d + "/x", "MAIL_TO", "a@b.example\r\nBcc: c@d.example"),
                    new String[] {"--dry-run"}, sink));
            T.throwsEx(IllegalArgumentException.class, () -> LegacyMain.start(
                    Map.of("LEGACY_DIR", d, "EXPORT_DIR", d + "/x"), new String[] {"--bogus"}, sink));
        });
    }

    private static String perms(Path p) throws Exception {
        return java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(p));
    }

    private static Path awaitFile(Path dir, String suffix) throws Exception {
        long end = System.nanoTime() + 6_000_000_000L;
        while (System.nanoTime() < end) {
            if (Files.isDirectory(dir)) {
                try (Stream<Path> s = Files.list(dir)) {
                    Path found = s.filter(p -> p.toString().endsWith(suffix)).findFirst().orElse(null);
                    if (found != null && Files.size(found) > 0) {
                        Thread.sleep(50); // let the writer finish
                        return found;
                    }
                }
            }
            Thread.sleep(25);
        }
        throw new AssertionError("no " + suffix + " file appeared in " + dir);
    }
}
