package tr.smartcity.legacy;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.Objects;

/**
 * Observer pattern, role ConcreteObserver: when the watched file has changed, makes the
 * time-stamped export copy and e-mails it as an attachment. Subject and body carry the
 * file name, its size, the record count, the file's modification time and the send time,
 * both with time zone, so the screenshots show that the mail followed the change at once.
 *
 * A failure (file unreadable, server unreachable, login refused) is printed and does not
 * stop the watcher; the export copy stays on disk.
 */
public final class EmailObserver implements FileEventObserver {
    /** How a finished message leaves: over SMTP ({@link SmtpClient#send}) or into an .eml file. */
    @FunctionalInterface
    public interface Transport {
        /** Delivers one message with one attached file. */
        void deliver(String from, String to, String subject, String body, Path attachment) throws IOException;
    }

    private final TimestampedExport export;
    private final Transport transport;
    private final String from;
    private final String to;
    private final ZoneId zone;
    private final PrintStream log;

    /**
     * @param export    makes the copy that is attached
     * @param transport sends the message, e.g. {@code smtpClient::send} or {@link #emlFile(Path)}
     * @param zone      time zone of the times in subject and body
     * @param log       where "mail sent" and failures are printed
     */
    public EmailObserver(TimestampedExport export, Transport transport, String from, String to,
            ZoneId zone, PrintStream log) {
        this.export = Objects.requireNonNull(export);
        this.transport = Objects.requireNonNull(transport);
        this.from = from;
        this.to = to;
        this.zone = zone;
        this.log = log;
    }

    /**
     * Transport for {@code --dry-run}: writes the message that would have been sent to
     * {@code <dir>/<attachment name>.eml} (mode rw-------) and connects to nothing.
     */
    public static Transport emlFile(Path dir) {
        return (from, to, subject, body, attachment) -> {
            String name = attachment.getFileName().toString();
            TimestampedExport.writePrivate(dir.resolve(name + ".eml"), SmtpClient.buildMessage(from, to, subject,
                    body, name, Files.readAllBytes(attachment), ZonedDateTime.now()));
        };
    }

    /** Exports the changed file and e-mails the copy. */
    @Override
    public void onFile(Path file, long modifiedMs) {
        try {
            Path copy = export.export(file);
            byte[] content = Files.readAllBytes(copy);
            LegacyRecords.Summary summary = LegacyRecords.summarise(content);
            long sendMs = System.currentTimeMillis();
            String name = copy.getFileName().toString();
            String modified = ConsoleObserver.format(modifiedMs, zone);
            String sent = ConsoleObserver.format(sendMs, zone);
            String subject = "[DigiBank] " + name + " (" + content.length + " bytes, " + summary.records()
                    + " records) modified " + modified + " sent " + sent;
            StringBuilder body = new StringBuilder();
            body.append("The DigiBank data file changed and its export is attached.\n\n");
            body.append("Exported file : ").append(name).append('\n');
            body.append("Source file   : ").append(file).append('\n');
            body.append("Size          : ").append(content.length).append(" bytes\n");
            body.append("Records       : ").append(summary.records()).append(" (read as ").append(summary.layout())
                    .append(", ").append(summary.charset().name()).append(")\n");
            body.append("File modified : ").append(modified).append('\n');
            body.append("Mail sent     : ").append(sent).append('\n');
            body.append("Delay         : ").append(sendMs - modifiedMs).append(" ms\n\n");
            body.append("First records:\n");
            for (String line : summary.preview()) {
                body.append("  ").append(line).append('\n');
            }
            body.append("\nSent by tr.smartcity.legacy.EmailObserver (Observer pattern).\n");
            transport.deliver(from, to, subject, body.toString(), copy);
            log.println("[" + ConsoleObserver.format(System.currentTimeMillis(), zone) + "] MAILED  " + name
                    + " to " + to + " (" + content.length + " bytes, " + summary.records()
                    + " records, file modified " + modified + ")");
        } catch (IOException | RuntimeException e) {
            log.println("[" + ConsoleObserver.format(System.currentTimeMillis(), zone) + "] MAIL FAILED for "
                    + file + ": " + e);
        }
    }
}
