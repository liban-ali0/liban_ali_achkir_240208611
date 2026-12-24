package tr.smartcity.crypto;

import java.util.List;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Accept and reject tables for the allow-list validators of the crypto sandbox. */
public final class SanitizerTest implements Suite {
    private static final long NOW = 1_800_000_000_000L;

    /** Strings no identifier field may ever accept. */
    private static final List<String> INJECTIONS = List.of(
            "", " ", "BTC'; DROP TABLE payments;--", "../../etc/passwd", "$(reboot)", "`id`",
            "<script>alert(1)</script>", "abc\ndef", "abc\u0000def", "a;b=c", "{\"op\":\"SETTLE\"}",
            "%0a%0d", "ａｂｃｄｅｆ１２３４５６７８９０", "x".repeat(65));

    @Override
    public void run(T t) {
        t.test("asset: only BTC, ETH and USDT pass", () -> {
            for (String ok : List.of("BTC", "ETH", "USDT")) {
                T.eq(ok, Sanitizer.asset(ok));
            }
            for (String bad : List.of("btc", "DOGE", "BTC ", " BTC", "BTCETH", "BTC\n")) {
                rejects(() -> Sanitizer.asset(bad));
            }
            rejects(() -> Sanitizer.asset(null));
            INJECTIONS.forEach(s -> rejects(() -> Sanitizer.asset(s)));
        });

        t.test("txRef: 8 to 64 ASCII letters and digits", () -> {
            for (String ok : List.of("abcd1234", "A".repeat(64), "Tx0000000000000001")) {
                T.eq(ok, Sanitizer.txRef(ok));
            }
            for (String bad : List.of("abc1234", "A".repeat(65), "abcd-1234", "abcd 1234", "abcdé1234", "abcd1234\n")) {
                rejects(() -> Sanitizer.txRef(bad));
            }
            rejects(() -> Sanitizer.txRef(null));
            INJECTIONS.forEach(s -> rejects(() -> Sanitizer.txRef(s)));
        });

        t.test("quoteId: 16 to 64 lower-case hex digits", () -> {
            for (String ok : List.of("0123456789abcdef", "f".repeat(64))) {
                T.eq(ok, Sanitizer.quoteId(ok));
            }
            for (String bad : List.of("0123456789abcde", "f".repeat(65), "0123456789ABCDEF", "0123456789abcdeg",
                    "0123456789abcdef\n")) {
                rejects(() -> Sanitizer.quoteId(bad));
            }
            rejects(() -> Sanitizer.quoteId(null));
            INJECTIONS.forEach(s -> rejects(() -> Sanitizer.quoteId(s)));
        });

        t.test("fiatMinor: 1 to 10 000 000.00", () -> {
            T.eq(1L, Sanitizer.fiatMinor(1));
            T.eq(1_000_000_000L, Sanitizer.fiatMinor(1_000_000_000L));
            for (long bad : new long[] {0, -1, 1_000_000_001L, Long.MAX_VALUE, Long.MIN_VALUE}) {
                rejects(() -> Sanitizer.fiatMinor(bad));
            }
        });

        t.test("assetUnits: positive and bounded", () -> {
            T.eq(1L, Sanitizer.assetUnits(1));
            T.eq(Sanitizer.MAX_ASSET_UNITS, Sanitizer.assetUnits(Sanitizer.MAX_ASSET_UNITS));
            for (long bad : new long[] {0, -5, Sanitizer.MAX_ASSET_UNITS + 1, Long.MAX_VALUE}) {
                rejects(() -> Sanitizer.assetUnits(bad));
            }
        });

        t.test("expiry: in the future, at most 10 minutes ahead", () -> {
            T.eq(NOW + 1, Sanitizer.expiry(NOW + 1, NOW));
            T.eq(NOW + 600_000, Sanitizer.expiry(NOW + 600_000, NOW));
            for (long bad : new long[] {NOW, NOW - 1, 0, -1, NOW + 600_001, Long.MAX_VALUE}) {
                rejects(() -> Sanitizer.expiry(bad, NOW));
            }
        });

        t.test("reply: at most 512 printable ASCII characters", () -> {
            T.eq("OK;id=1", Sanitizer.reply("OK;id=1"));
            T.eq("x".repeat(512), Sanitizer.reply("x".repeat(512)));
            for (String bad : List.of("", "x".repeat(513), "OK\u0000", "OK\r", "OK\u001b[2J", "ÖK")) {
                rejects(() -> Sanitizer.reply(bad));
            }
            rejects(() -> Sanitizer.reply(null));
        });

        t.test("number: plain decimal digits only, no sign, no overflow", () -> {
            T.eq(0L, Sanitizer.number("0"));
            T.eq(999_999_999_999_999_999L, Sanitizer.number("999999999999999999"));
            for (String bad : List.of("", "-1", "+1", "1.0", "1e3", "0x10", " 1", "1 ", "١٢٣", "1".repeat(19))) {
                rejects(() -> Sanitizer.number(bad));
            }
            rejects(() -> Sanitizer.number(null));
        });

        t.test("a rejection never echoes the rejected value", () -> {
            IllegalArgumentException e = T.throwsEx(IllegalArgumentException.class,
                    () -> Sanitizer.txRef("<script>alert(1)</script>"));
            T.check(!e.getMessage().contains("script"), "message leaks input: " + e.getMessage());
        });
    }

    private static void rejects(T.ThrowingRunnable body) {
        T.throwsEx(IllegalArgumentException.class, body);
    }
}
