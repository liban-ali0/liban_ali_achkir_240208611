package tr.smartcity.legacy;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * Observer pattern, role ConcreteObserver: prints one line per file change with the time
 * of detection and the file's modification time. This is the line to screenshot next to
 * the legacy program and the received e-mail.
 */
public final class ConsoleObserver implements FileEventObserver {
    /** Time format of all legacy output: local time with UTC offset and zone name. */
    public static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS xxx '['VV']'", Locale.ROOT);

    private final PrintStream out;
    private final ZoneId zone;

    /** Prints to the given stream using the given time zone. */
    public ConsoleObserver(PrintStream out, ZoneId zone) {
        this.out = out;
        this.zone = zone;
    }

    /** Formats an instant (epoch milliseconds) in the given zone with offset and zone name. */
    public static String format(long epochMs, ZoneId zone) {
        return TIME.format(Instant.ofEpochMilli(epochMs).atZone(zone));
    }

    /** Prints the change: detection time, file, size and modification time. */
    @Override
    public void onFile(Path file, long modifiedMs) {
        String size;
        try {
            size = Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS).size() + " bytes";
        } catch (IOException e) {
            size = "size unknown";
        }
        out.println("[" + format(System.currentTimeMillis(), zone) + "] CHANGED " + file + " (" + size
                + ", modified " + format(modifiedMs, zone) + ")");
    }
}
