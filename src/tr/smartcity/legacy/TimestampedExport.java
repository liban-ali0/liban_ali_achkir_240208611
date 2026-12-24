package tr.smartcity.legacy;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Objects;

/**
 * Makes the "exported txt file with today's time stamp": copies the legacy data file to
 * {@code <exportDir>/<NAME>_yyyyMMdd_HHmmss.txt}, for example {@code BANKA_20261224_181530.txt}.
 * The copy is a snapshot that the legacy program can no longer change; it is what gets e-mailed.
 */
public final class TimestampedExport {
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss", Locale.ROOT);

    private final Path exportDir;
    private final Clock clock;

    /** Exports into {@code exportDir} (created when needed), named with the system's local time. */
    public TimestampedExport(Path exportDir) {
        this(exportDir, Clock.systemDefaultZone());
    }

    /** Exports into {@code exportDir}, taking the time and zone from the given clock (tests). */
    public TimestampedExport(Path exportDir, Clock clock) {
        this.exportDir = Objects.requireNonNull(exportDir);
        this.clock = Objects.requireNonNull(clock);
    }

    /** The directory the copies are written to. */
    public Path directory() {
        return exportDir;
    }

    /**
     * Copies the file and returns the path of the copy. An existing export is never
     * overwritten: a second export in the same second gets the suffix {@code _2}, and so on.
     */
    public Path export(Path source) throws IOException {
        byte[] content = Files.readAllBytes(source);
        Files.createDirectories(exportDir);
        String name = source.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String stem = (dot > 0 ? name.substring(0, dot) : name).toUpperCase(Locale.ROOT)
                .replaceAll("[^A-Z0-9._-]", "_");
        String base = stem + "_" + STAMP.format(ZonedDateTime.now(clock));
        for (int n = 1;; n++) {
            Path target = exportDir.resolve(base + (n == 1 ? "" : "_" + n) + ".txt");
            try {
                return Files.write(target, content, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            } catch (FileAlreadyExistsException e) {
                // same second as an earlier export: try the next suffix
            }
        }
    }
}
