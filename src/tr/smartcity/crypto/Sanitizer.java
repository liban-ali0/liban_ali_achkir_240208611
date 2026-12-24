package tr.smartcity.crypto;

import java.util.Set;
import java.util.regex.Pattern;

/**
 * Allow-list validators for every value that crosses the crypto boundary, in
 * either direction. Each returns its argument when it is acceptable and throws
 * IllegalArgumentException naming the field (never the value) when it is not.
 */
public final class Sanitizer {
    /** Assets the bank accepts. */
    public static final Set<String> ASSETS = Set.of("BTC", "ETH", "USDT");
    /** Largest fiat amount of one payment, in minor units (10 000 000.00). */
    public static final long MAX_FIAT_MINOR = 10_000_000_00L;
    /** Largest asset amount of one quote, in the asset's smallest unit. */
    public static final long MAX_ASSET_UNITS = 1_000_000_000_000_000_000L;
    /** A quote may be valid for at most this long. */
    public static final long MAX_EXPIRY_AHEAD_MS = 600_000;
    /** Longest accepted reply, in characters. */
    public static final int MAX_REPLY_CHARS = 512;

    // [0-9] and \z on purpose: \d can match non-ASCII digits and $ allows a trailing newline.
    private static final Pattern TX_REF = Pattern.compile("[A-Za-z0-9]{8,64}\\z");
    private static final Pattern QUOTE_ID = Pattern.compile("[a-f0-9]{16,64}\\z");
    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,18}\\z");
    private static final Pattern ERROR_CODE = Pattern.compile("[A-Z_]{1,32}\\z");

    private Sanitizer() {
    }

    /** Asset symbol: exactly one of {@link #ASSETS}. */
    public static String asset(String v) {
        return require(v != null && ASSETS.contains(v), "asset", v);
    }

    /** Transfer reference: 8 to 64 ASCII letters and digits. */
    public static String txRef(String v) {
        return require(v != null && TX_REF.matcher(v).matches(), "txRef", v);
    }

    /** Quote id: 16 to 64 lower-case hex digits. */
    public static String quoteId(String v) {
        return require(v != null && QUOTE_ID.matcher(v).matches(), "quoteId", v);
    }

    /** Error code on the wire: 1 to 32 upper-case letters or underscores. */
    public static String errorCode(String v) {
        return require(v != null && ERROR_CODE.matcher(v).matches(), "error", v);
    }

    /** Fiat amount in minor units: 1 to {@link #MAX_FIAT_MINOR}. */
    public static long fiatMinor(long v) {
        return require(v >= 1 && v <= MAX_FIAT_MINOR, "fiatMinor", v);
    }

    /** Asset amount in smallest units: 1 to {@link #MAX_ASSET_UNITS}. */
    public static long assetUnits(long v) {
        return require(v >= 1 && v <= MAX_ASSET_UNITS, "assetUnits", v);
    }

    /** Expiry time: after nowMs and at most ten minutes after it. */
    public static long expiry(long expiresTs, long nowMs) {
        // Compared without adding to nowMs, so no input can overflow the check.
        return require(expiresTs > nowMs && expiresTs - nowMs <= MAX_EXPIRY_AHEAD_MS, "expiresTs", expiresTs);
    }

    /** A raw reply: 1 to {@link #MAX_REPLY_CHARS} printable ASCII characters. */
    public static String reply(String v) {
        boolean ok = v != null && !v.isEmpty() && v.length() <= MAX_REPLY_CHARS
                && v.chars().allMatch(c -> c >= 0x20 && c <= 0x7e);
        return require(ok, "reply", v);
    }

    /** Parses an unsigned decimal number of at most 18 ASCII digits. */
    public static long number(String v) {
        require(v != null && NUMBER.matcher(v).matches(), "number", v);
        return Long.parseLong(v);
    }

    private static <V> V require(boolean ok, String field, V value) {
        if (!ok) {
            throw new IllegalArgumentException("invalid " + field);
        }
        return value;
    }
}
