package tr.smartcity.crypto;

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Stand-in for the third-party provider (a concrete Adaptee of the Adapter
 * pattern). It quotes at fixed rates, remembers open quotes and settles each
 * one once. A fault mode, switchable while running, makes it misbehave the way
 * an unreliable or hostile provider would.
 */
public final class SimulatedCryptoApi implements ThirdPartyCryptoApi {
    /** How the provider behaves. */
    public enum Fault {
        /** Normal answers. */
        OK,
        /** Answers that follow no format. */
        GARBAGE,
        /** A reply far beyond any sane length. */
        OVERSIZE,
        /** Sleeps {@link #HANG_MS} before answering. */
        HANG,
        /** A well-formed refusal. */
        ERROR
    }

    /** How long a call sleeps in HANG mode. */
    public static final long HANG_MS = 2000;
    /** How long a quote stays valid. */
    public static final long QUOTE_TTL_MS = 60_000;
    private static final int MAX_OPEN_QUOTES = 1024;

    /** One tradable asset: smallest units per coin and the fixed coin price in fiat minor units. */
    private record Rate(long unitsPerCoin, long fiatMinorPerCoin) {
    }

    private static final Map<String, Rate> RATES = Map.of(
            "BTC", new Rate(100_000_000L, 3_500_000_00L),   // satoshi, 3 500 000.00 per BTC
            "ETH", new Rate(1_000_000_000L, 120_000_00L),   // gwei, 120 000.00 per ETH
            "USDT", new Rate(1_000_000L, 40_00L));          // micro, 40.00 per USDT

    private final LongSupplier clockMs;
    private final SecureRandom random = new SecureRandom();
    /** Open quotes: id to expiry time. */
    private final Map<String, Long> quotes = new HashMap<>();
    private volatile Fault fault = Fault.OK;

    /** Creates a provider reading time (epoch milliseconds) from the given clock. */
    public SimulatedCryptoApi(LongSupplier clockMs) {
        this.clockMs = clockMs;
        random.nextBytes(new byte[1]); // seed now, not inside the first timed call
    }

    /** Switches the fault mode; takes effect on the next call. */
    public void setFault(Fault fault) {
        this.fault = fault;
    }

    /** The current fault mode. */
    public Fault fault() {
        return fault;
    }

    /** Answers one call in the vendor format, or misbehaves as the fault mode says. */
    @Override
    public String call(String method, String rawArgs) {
        switch (fault) {
            case GARBAGE:
                return "<html>\u0000502 Bad Gateway'; DROP TABLE quotes;--";
            case OVERSIZE:
                return "OK;id=" + "a".repeat(100_000);
            case ERROR:
                return "ERR;provider_down";
            case HANG:
                try {
                    Thread.sleep(HANG_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return "ERR;interrupted";
                }
                break;
            default:
                break;
        }
        Map<String, String> args = parse(rawArgs);
        return switch (method) {
            case "quote" -> quote(args.get("asset"), args.get("fiat"));
            case "settle" -> settle(args.get("id"));
            default -> "ERR;unknown_method";
        };
    }

    private synchronized String quote(String asset, String fiat) {
        Rate rate = asset == null ? null : RATES.get(asset.toUpperCase(Locale.ROOT));
        if (rate == null || fiat == null) {
            return "ERR;bad_args";
        }
        long units;
        try {
            units = Math.multiplyExact(Long.parseLong(fiat), rate.unitsPerCoin()) / rate.fiatMinorPerCoin();
        } catch (ArithmeticException | IllegalArgumentException e) { // overflow or not a number
            return "ERR;bad_args";
        }
        if (units <= 0) {
            return "ERR;amount_too_small";
        }
        long now = clockMs.getAsLong();
        if (quotes.size() >= MAX_OPEN_QUOTES) {
            quotes.values().removeIf(exp -> exp <= now);
            if (quotes.size() >= MAX_OPEN_QUOTES) {
                return "ERR;busy";
            }
        }
        byte[] raw = new byte[16];
        random.nextBytes(raw);
        String id = HexFormat.of().formatHex(raw);
        long exp = now + QUOTE_TTL_MS;
        quotes.put(id, exp);
        return "OK;id=" + id + ";units=" + units + ";exp=" + exp;
    }

    private synchronized String settle(String id) {
        Long exp = id == null ? null : quotes.remove(id); // a quote settles at most once
        if (exp == null) {
            return "ERR;unknown_quote";
        }
        if (exp <= clockMs.getAsLong()) {
            return "ERR;quote_expired";
        }
        return "OK;id=" + id + ";status=CONFIRMED";
    }

    /** Splits {@code key=value;key=value}; pieces without '=' are ignored. */
    private static Map<String, String> parse(String rawArgs) {
        Map<String, String> args = new HashMap<>();
        for (String part : rawArgs == null ? new String[0] : rawArgs.split(";")) {
            int eq = part.indexOf('=');
            if (eq > 0) {
                args.put(part.substring(0, eq), part.substring(eq + 1));
            }
        }
        return args;
    }
}
