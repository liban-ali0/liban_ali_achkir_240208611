package tr.smartcity.legacy;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;

/**
 * Bonus task: watches the directory in which the legacy DigiBank program keeps its
 * {@code BANKA.TXT} and e-mails a time-stamped export of the file whenever it changes.
 *
 * Observer pattern wiring: {@link LegacyFileWatcher} is the Subject; {@link ConsoleObserver}
 * and {@link EmailObserver} (behind the rate-limiting {@link CoalescingObserver}) are the
 * ConcreteObservers subscribed to it.
 *
 * Configuration comes from the environment, so no secret is ever in a file of the project:
 * <pre>
 * LEGACY_DIR   directory to watch (the C: drive of the Wine prefix or VM share)   required
 * LEGACY_GLOB  file-name pattern, case-insensitive                                default *.txt
 * EXPORT_DIR   where the time-stamped copies (and dry-run .eml files) are written default run/legacy-export
 * SMTP_HOST    mail server, e.g. smtp.gmail.com                                   required unless --dry-run
 * SMTP_PORT    465 (implicit TLS) or 587 (STARTTLS)                               default 465
 * SMTP_USER    login name, normally the full address                              required unless --dry-run
 * SMTP_PASS    app password                                                       required unless --dry-run
 * MAIL_FROM    sender address                                                     default SMTP_USER
 * MAIL_TO      recipient address                                                  default MAIL_FROM
 * </pre>
 * Options: {@code --dry-run} writes the message as an .eml file into EXPORT_DIR instead of
 * connecting; {@code --send-existing} also mails a matching file that exists at start;
 * {@code --starttls} / {@code --implicit-tls} override the choice made from the port;
 * {@code --smtp-trace} prints the SMTP dialogue (the password is shown as ***).
 */
public final class LegacyMain {
    /** At most one mail per file in this many milliseconds. */
    public static final long MAIL_INTERVAL_MS = 10_000;
    private static final List<String> OPTIONS =
            List.of("--dry-run", "--send-existing", "--starttls", "--implicit-tls", "--smtp-trace");

    /** A running watcher; closing it stops the watcher and the mail thread. */
    public static final class Running implements AutoCloseable {
        private final LegacyFileWatcher watcher;
        private final CoalescingObserver mail;

        private Running(LegacyFileWatcher watcher, CoalescingObserver mail) {
            this.watcher = watcher;
            this.mail = mail;
        }

        /** Stops watching; a mail waiting in its quiet period is dropped. */
        @Override
        public void close() {
            watcher.stop();
            mail.close();
        }
    }

    private LegacyMain() {
    }

    /** Starts the watcher from the process environment and runs until the process is stopped (Ctrl+C). */
    public static void main(String[] args) throws Exception {
        if (List.of(args).contains("--help")) {
            System.out.println("usage: ./run.sh legacy " + String.join(" ", OPTIONS.stream().map(o -> "[" + o + "]").toList())
                    + "\nenvironment: LEGACY_DIR LEGACY_GLOB EXPORT_DIR SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASS MAIL_FROM MAIL_TO");
            return;
        }
        Running running;
        try {
            running = start(System.getenv(), args, System.out);
        } catch (IllegalArgumentException | IOException e) {
            System.err.println("legacy: " + e.getMessage());
            System.exit(2);
            return;
        }
        Runtime.getRuntime().addShutdownHook(new Thread(running::close));
        new CountDownLatch(1).await(); // the watcher is a daemon thread: keep the process alive
    }

    /**
     * Builds and starts the watcher with its observers and prints the start-up banner.
     *
     * @throws IllegalArgumentException if a setting is missing or invalid (the message names it)
     * @throws IOException              if the directory cannot be watched
     */
    public static Running start(Map<String, String> env, String[] args, PrintStream out) throws IOException {
        List<String> opts = List.of(args);
        for (String o : opts) {
            if (!OPTIONS.contains(o)) {
                throw new IllegalArgumentException("unknown option " + o + " (try --help)");
            }
        }
        boolean dryRun = opts.contains("--dry-run");
        Path dir = Path.of(required(env, "LEGACY_DIR"));
        if (!Files.isDirectory(dir)) {
            throw new IllegalArgumentException("LEGACY_DIR is not a directory: " + dir);
        }
        dir = dir.toRealPath();
        String glob = env.getOrDefault("LEGACY_GLOB", "*.txt");
        Path exportDir = Path.of(env.getOrDefault("EXPORT_DIR", "run/legacy-export"));
        TimestampedExport.createPrivateDirectory(exportDir);
        exportDir = exportDir.toRealPath();
        // Exports hold customer records: an existing directory is closed to other users too.
        Files.setPosixFilePermissions(exportDir, PosixFilePermissions.fromString("rwx------"));
        if (exportDir.equals(dir)) {
            throw new IllegalArgumentException("EXPORT_DIR must not be the watched directory (each export would trigger a new mail)");
        }
        ZoneId zone = ZoneId.systemDefault();

        EmailObserver.Transport transport;
        String from;
        String how;
        if (dryRun) {
            from = env.getOrDefault("MAIL_FROM", env.getOrDefault("SMTP_USER", "digibank@example.invalid"));
            transport = EmailObserver.emlFile(exportDir);
            how = "DRY RUN: no connection; each message is written to " + exportDir + "/<export name>.eml";
        } else {
            String host = required(env, "SMTP_HOST");
            String user = required(env, "SMTP_USER");
            int port;
            try {
                port = Integer.parseInt(env.getOrDefault("SMTP_PORT", "465").trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("SMTP_PORT is not a number");
            }
            SmtpClient smtp = new SmtpClient(host, port, user, required(env, "SMTP_PASS").toCharArray());
            if (opts.contains("--starttls") || opts.contains("--implicit-tls")) {
                smtp.startTls(opts.contains("--starttls"));
            }
            if (opts.contains("--smtp-trace")) {
                smtp.trace(line -> out.println("    smtp " + line));
            }
            from = env.getOrDefault("MAIL_FROM", user);
            transport = smtp::send;
            how = "SMTP " + host + ":" + port + " (" + smtp.mode() + ", certificate and host name verified), user "
                    + user + ", password set (not shown)";
        }
        String to = env.getOrDefault("MAIL_TO", from);
        SmtpClient.address("MAIL_FROM", from);
        SmtpClient.address("MAIL_TO", to);

        LegacyFileWatcher watcher = new LegacyFileWatcher(dir, glob, LegacyFileWatcher.DEFAULT_SETTLE_MS,
                opts.contains("--send-existing"));
        // The export reads through the watcher, i.e. relative to the directory handle opened at start.
        TimestampedExport export = new TimestampedExport(exportDir, Clock.systemDefaultZone(), watcher::read);
        CoalescingObserver mail = new CoalescingObserver(
                new EmailObserver(export, transport, from, to, zone, out), MAIL_INTERVAL_MS);
        watcher.subscribe(new ConsoleObserver(out, zone));
        watcher.subscribe(mail);

        out.println("DigiBank legacy watcher (Observer pattern: LegacyFileWatcher -> ConsoleObserver, EmailObserver)");
        out.println("  started   : " + ConsoleObserver.format(System.currentTimeMillis(), zone));
        out.println("  watching  : " + dir + "  files " + glob + " (case-insensitive)"
                + (opts.contains("--send-existing") ? ", existing files are sent now" : ", existing files are sent when they change"));
        out.println("  exports   : " + exportDir + "/<NAME>_yyyyMMdd_HHmmss.txt");
        out.println("  mail      : from " + from + " to " + to + ", at most one per file every "
                + MAIL_INTERVAL_MS / 1000 + " s");
        out.println("  transport : " + how);
        out.println("  waiting for changes, stop with Ctrl+C");
        try {
            watcher.start();
        } catch (IOException | RuntimeException e) {
            mail.close();
            throw e;
        }
        return new Running(watcher, mail);
    }

    private static String required(Map<String, String> env, String name) {
        String v = env.get(name);
        if (v == null || v.isBlank()) {
            throw new IllegalArgumentException("environment variable " + name + " is not set");
        }
        return v.trim();
    }
}
