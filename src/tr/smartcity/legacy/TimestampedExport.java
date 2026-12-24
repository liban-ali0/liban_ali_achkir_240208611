package tr.smartcity.legacy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Objects;

/**
 * Makes the "exported txt file with today's time stamp": copies the legacy data file to
 * {@code <exportDir>/<NAME>_yyyyMMdd_HHmmss.txt}, for example {@code BANKA_20261224_181530.txt}.
 * The copy is a snapshot that the legacy program can no longer change; it is what gets e-mailed.
 *
 * The source directory is written by an untrusted program, so the source is never followed
 * as a link: a symbolic link named BANKA.TXT that points at a private file is refused, as is
 * a file reached through a linked directory, a file with a second name (hard link) and a
 * file larger than {@link #MAX_BYTES}.
 * Exports hold customer records: the directory is created rwx------ and every file rw-------.
 */
public final class TimestampedExport {
    /** Largest file that is exported and mailed; the legacy data file is a few kilobytes. */
    public static final long MAX_BYTES = 5L << 20;
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss", Locale.ROOT);

    /** Reads the content of a source file; the place where the "is this file safe to send" checks live. */
    @FunctionalInterface
    public interface Reader {
        /** Returns the content, or throws if the file must not be exported. */
        byte[] read(Path source) throws IOException;
    }

    private final Path exportDir;
    private final Clock clock;
    private final Reader reader;

    /** Exports into {@code exportDir} (created when needed), named with the system's local time. */
    public TimestampedExport(Path exportDir) {
        this(exportDir, Clock.systemDefaultZone());
    }

    /** Exports into {@code exportDir}, taking the time and zone from the given clock (tests). */
    public TimestampedExport(Path exportDir, Clock clock) {
        this(exportDir, clock, TimestampedExport::readRegularFile);
    }

    /**
     * Exports into {@code exportDir}, reading sources through {@code reader}. {@link LegacyMain}
     * passes {@link LegacyFileWatcher#read}, which reads relative to the directory handle the
     * watcher opened at start instead of resolving the path again.
     */
    public TimestampedExport(Path exportDir, Clock clock, Reader reader) {
        this.exportDir = Objects.requireNonNull(exportDir);
        this.clock = Objects.requireNonNull(clock);
        this.reader = Objects.requireNonNull(reader);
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
        byte[] content = reader.read(source);
        createPrivateDirectory(exportDir);
        String name = source.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String stem = (dot > 0 ? name.substring(0, dot) : name).toUpperCase(Locale.ROOT)
                .replaceAll("[^A-Z0-9._-]", "_");
        String base = stem + "_" + STAMP.format(ZonedDateTime.now(clock));
        for (int n = 1;; n++) {
            Path target = exportDir.resolve(base + (n == 1 ? "" : "_" + n) + ".txt");
            try {
                return writePrivate(target, content);
            } catch (FileAlreadyExistsException e) {
                // same second as an earlier export: try the next suffix
            }
        }
    }

    /**
     * Reads a file without following links. The path must name a regular file directly: its
     * last element must not be a symbolic link and its directory must be given by its real path.
     * The stream itself is opened with NOFOLLOW_LINKS, so swapping the file for a link between
     * the check and the read does not help an attacker.
     */
    public static byte[] readRegularFile(Path source) throws IOException {
        Path given = source.toAbsolutePath().normalize();
        Path parent = given.getParent();
        if (parent == null || !parent.equals(parent.toRealPath())) {
            throw new IOException("refused: " + source + " is reached through a symbolic link");
        }
        BasicFileAttributes a = Files.readAttributes(source, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!a.isRegularFile()) {
            throw new IOException("refused: " + source + " is not a regular file (symbolic link or device)");
        }
        if (!singleLink(source)) {
            throw new IOException("refused: " + source + " is a hard link to a file that has another name");
        }
        try (InputStream in = Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS)) {
            byte[] content = in.readNBytes((int) MAX_BYTES + 1);
            if (content.length > MAX_BYTES) {
                throw new IOException("refused: " + source + " is larger than " + MAX_BYTES + " bytes");
            }
            return content;
        }
    }

    /**
     * True if the file has exactly one name. A second name (hard link) could make a private
     * file from elsewhere appear in the watched directory as a regular file. The count comes
     * from the "unix" attribute view; on a platform without it the check is skipped (true).
     */
    static boolean singleLink(Path file) throws IOException {
        try {
            return ((Number) Files.getAttribute(file, "unix:nlink", LinkOption.NOFOLLOW_LINKS)).intValue() == 1;
        } catch (UnsupportedOperationException | IllegalArgumentException e) {
            return true; // no unix view here (Windows): link counts cannot be read
        }
    }

    /** Creates the directory (and missing parents) with mode rwx------; an existing one is left as it is. */
    public static void createPrivateDirectory(Path dir) throws IOException {
        Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    }

    /**
     * Creates a new file with mode rw------- and only then writes the content, so the data
     * is never readable by other users. Fails with FileAlreadyExistsException if the file exists.
     */
    public static Path writePrivate(Path target, byte[] content) throws IOException {
        Files.createFile(target, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        return Files.write(target, content);
    }
}
