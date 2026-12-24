package tr.smartcity.common;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Guards the sources against formatting that depends on the host's default
 * locale. {@code String.format("%02d", 7)} gives Arabic-Indic digits on an
 * ar-SA host and {@code "LIGHT".toLowerCase()} gives a dotless i on a tr-TR
 * host, so a device id, user name, file name or protocol field built that
 * way differs from host to host. Every such call in {@code src/} must name
 * its locale; the classes that cannot take one are not used at all.
 */
public final class LocaleGuardTest implements Suite {
    /** Calls that are safe only if their first argument is a Locale. */
    private static final List<String> LOCALE_FIRST =
            List.of("String.format(", ".printf(", ".toLowerCase(", ".toUpperCase(");
    /** Calls that are safe only if a Locale appears among their arguments. */
    private static final List<String> LOCALE_SOMEWHERE = List.of("DateTimeFormatter.ofPattern(");
    /** Calls and classes that always use the default locale, or are easy to use that way. */
    private static final List<String> BANNED = List.of(".formatted(", "new Formatter(", "new Scanner(",
            "NumberFormat.get", "new DecimalFormat(", "new SimpleDateFormat(", "MessageFormat.format(");
    /**
     * Exceptions, as "File.java: text of the line". Only text that a person
     * reads and no program parses (a log line, a GUI label) may be listed,
     * each with a comment saying so. Empty at present: every call names a locale.
     */
    private static final Set<String> ALLOWED = Set.of();

    /** Returns the violations in one source text, as "name:line: code". */
    static List<String> violations(String name, String source) {
        List<String> found = new ArrayList<>();
        String[] lines = source.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String code = stripComment(lines[i]);
            // The arguments may continue on the next lines: look at the call together with what follows.
            String rest = code + " " + (i + 1 < lines.length ? stripComment(lines[i + 1]) : "")
                    + " " + (i + 2 < lines.length ? stripComment(lines[i + 2]) : "");
            boolean bad = false;
            for (String call : LOCALE_FIRST) {
                for (int at = code.indexOf(call); at >= 0; at = code.indexOf(call, at + 1)) {
                    String args = rest.substring(at + call.length()).stripLeading();
                    bad |= !(args.startsWith("Locale.") || args.startsWith("java.util.Locale."));
                }
            }
            for (String call : LOCALE_SOMEWHERE) {
                for (int at = code.indexOf(call); at >= 0; at = code.indexOf(call, at + 1)) {
                    bad |= !rest.substring(at).contains("Locale.");
                }
            }
            for (String call : BANNED) {
                bad |= code.contains(call);
            }
            if (bad && !ALLOWED.contains(name + ": " + lines[i].strip())) {
                found.add(name + ":" + (i + 1) + ": " + lines[i].strip());
            }
        }
        return found;
    }

    /** The line without a Javadoc or block-comment body and without a trailing line comment. */
    private static String stripComment(String line) {
        String s = line.strip();
        if (s.startsWith("*") || s.startsWith("/*") || s.startsWith("//")) {
            return "";
        }
        int at = line.indexOf(" // ");
        return at < 0 ? line : line.substring(0, at);
    }

    @Override
    public void run(T t) throws Exception {
        t.test("locale guard: the scanner finds calls without a Locale and accepts calls with one", () -> {
            T.eq(1, violations("A.java", "String id = String.format(\"gate-%02d\", i);").size());
            T.eq(1, violations("A.java", "String id = String.format(\n        \"gate-%02d\", i);").size());
            T.eq(1, violations("A.java", "String id = \"gate-%02d\".formatted(i);").size());
            T.eq(1, violations("A.java", "return kind.name().toLowerCase();").size());
            T.eq(1, violations("A.java", "return s.toUpperCase() + t.toUpperCase(Locale.ROOT);").size());
            T.eq(1, violations("A.java", "out.printf(\"%d%n\", n);").size());
            T.eq(1, violations("A.java", "DateTimeFormatter f = DateTimeFormatter.ofPattern(\"HH:mm\");").size());
            T.eq(1, violations("A.java", "NumberFormat f = NumberFormat.getInstance();").size());
            T.eq(List.of(), violations("A.java", "String id = String.format(Locale.ROOT, \"gate-%02d\", i);"));
            T.eq(List.of(), violations("A.java", "String id = String.format(\n        Locale.ROOT, \"%02d\", i);"));
            T.eq(List.of(), violations("A.java", "return s.toLowerCase(Locale.ROOT).toUpperCase(java.util.Locale.ROOT);"));
            T.eq(List.of(), violations("A.java", "out.printf(Locale.ROOT, \"%d%n\", n);"));
            T.eq(List.of(), violations("A.java", "f = DateTimeFormatter.ofPattern(\"HH:mm\",\n        Locale.ROOT);"));
            T.eq(List.of(), violations("A.java", "     * ASCII digits: {@code String.format(\"%02d\")} would not do"));
            T.eq(List.of(), violations("A.java", "int x = 1; // not String.format(\"%d\", x)"));
        });

        t.test("locale guard: no source file formats or changes case with the default locale", () -> {
            List<String> found = new ArrayList<>();
            try (Stream<Path> s = Files.walk(Path.of("src"))) {
                for (Path f : s.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                    found.addAll(violations(f.getFileName().toString(), read(f)));
                }
            }
            T.check(found.isEmpty(), found.size() + " locale-dependent calls:\n  " + String.join("\n  ", found));
        });
    }

    private static String read(Path f) throws IOException {
        return Files.readString(f);
    }
}
