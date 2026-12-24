package tr.smartcity.legacy;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Tolerant reader of the legacy data file, used only for the record count and the preview
 * in the e-mail. The attachment is always the unmodified file.
 *
 * The real layout is not known until the program has been run, so nothing is required of
 * the file. Two readings are tried:
 * <ul>
 * <li>Fixed records: the debug information of digibank.exe describes a 1087-byte Pascal
 *     record (six length-prefixed strings and one flag byte) written to a typed file. If
 *     the size is a multiple of 1087 and every length byte is in range, the file is read
 *     that way.</li>
 * <li>Text lines otherwise: every non-empty line counts as one record.</li>
 * </ul>
 * Text is decoded as UTF-8 if it is valid UTF-8, otherwise as the Turkish DOS code page
 * 857 or the Turkish Windows code page 1254, whichever yields more Turkish letters.
 */
public final class LegacyRecords {
    /** Size of one record according to the debug information of the executable. */
    public static final int RECORD_BYTES = 1087;
    /** Number of records or lines shown in a preview. */
    public static final int PREVIEW_LINES = 5;
    private static final int PREVIEW_CHARS = 120;
    // Offset and capacity of the length-prefixed strings: name, surname, date, money, bank code, address.
    private static final int[] FIELD_AT = {0, 31, 62, 318, 574, 830};
    private static final int[] FIELD_MAX = {30, 30, 255, 255, 255, 255};
    // Bytes of the letters "ğĞıİşŞçÇöÖüÜ" in each code page.
    private static final int[] TURKISH_857 = {0xA7, 0xA6, 0x8D, 0x98, 0x9F, 0x9E, 0x87, 0x80, 0x94, 0x99, 0x81, 0x9A};
    private static final int[] TURKISH_1254 = {0xF0, 0xD0, 0xFD, 0xDD, 0xFE, 0xDE, 0xE7, 0xC7, 0xF6, 0xD6, 0xFC, 0xDC};

    /**
     * Result of reading a file.
     *
     * @param layout  "fixed 1087-byte records" or "text lines"
     * @param records number of records (fixed layout) or of non-empty lines
     * @param charset charset the preview was decoded with
     * @param preview the first few records or lines, made printable
     */
    public record Summary(String layout, int records, Charset charset, List<String> preview) {
    }

    private LegacyRecords() {
    }

    /** Reads the content of a data file; never fails, whatever the bytes are. */
    public static Summary summarise(byte[] data) {
        Charset cs = guessCharset(data);
        if (looksFixed(data)) {
            List<String> preview = new ArrayList<>();
            int n = data.length / RECORD_BYTES;
            for (int r = 0; r < Math.min(n, PREVIEW_LINES); r++) {
                StringBuilder sb = new StringBuilder();
                for (int f = 0; f < FIELD_AT.length; f++) {
                    int at = r * RECORD_BYTES + FIELD_AT[f];
                    sb.append(f == 0 ? "" : " | ").append(new String(data, at + 1, data[at] & 0xFF, cs).strip());
                }
                preview.add(printable(sb.toString()));
            }
            return new Summary("fixed " + RECORD_BYTES + "-byte records", n, cs, List.copyOf(preview));
        }
        List<String> preview = new ArrayList<>();
        int count = 0;
        for (String line : new String(data, cs).split("\r\n|\r|\n")) {
            if (!line.isBlank()) {
                if (count++ < PREVIEW_LINES) {
                    preview.add(printable(line));
                }
            }
        }
        return new Summary("text lines", count, cs, List.copyOf(preview));
    }

    /** Guesses the text encoding: UTF-8 if valid, else code page 857 or 1254 by counting Turkish letters. */
    public static Charset guessCharset(byte[] data) {
        try {
            StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(data));
            return StandardCharsets.UTF_8;
        } catch (CharacterCodingException e) {
            // not UTF-8: one of the single-byte Turkish code pages
        }
        String name = count(data, TURKISH_1254) > count(data, TURKISH_857) ? "windows-1254" : "IBM857";
        return Charset.isSupported(name) ? Charset.forName(name) : StandardCharsets.ISO_8859_1;
    }

    /** True if the size is a multiple of the record size and every string length fits its field. */
    private static boolean looksFixed(byte[] data) {
        if (data.length == 0 || data.length % RECORD_BYTES != 0) {
            return false;
        }
        for (int r = 0; r < data.length; r += RECORD_BYTES) {
            for (int f = 0; f < FIELD_AT.length; f++) {
                if ((data[r + FIELD_AT[f]] & 0xFF) > FIELD_MAX[f]) {
                    return false;
                }
            }
        }
        return true;
    }

    private static int count(byte[] data, int[] wanted) {
        int n = 0;
        for (byte b : data) {
            for (int w : wanted) {
                if ((b & 0xFF) == w) {
                    n++;
                }
            }
        }
        return n;
    }

    /** Replaces control characters by '.' and cuts the line to a preview length. */
    private static String printable(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length() && i < PREVIEW_CHARS; i++) {
            char c = s.charAt(i);
            sb.append(Character.isISOControl(c) || c == '�' ? '.' : c);
        }
        return s.length() > PREVIEW_CHARS ? sb + "..." : sb.toString();
    }
}
