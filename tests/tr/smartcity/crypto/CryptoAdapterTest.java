package tr.smartcity.crypto;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import tr.smartcity.crypto.CryptoPaymentProvider.Quote;
import tr.smartcity.crypto.CryptoPaymentProvider.Settlement;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the Adapter: clean calls are translated, every malformed adaptee reply is rejected. */
public final class CryptoAdapterTest implements Suite {
    private static final long NOW = 1_800_000_000_000L;
    private static final String ID = "0123456789abcdef0123456789abcdef";
    private static final String REF = "TXREF00000001";

    @Override
    public void run(T t) {
        t.test("quote and settle through the simulated provider", () -> {
            AtomicLong clock = new AtomicLong(NOW);
            CryptoGatewayAdapter adapter = new CryptoGatewayAdapter(new SimulatedCryptoApi(clock::get), clock::get);
            for (String asset : List.of("BTC", "ETH", "USDT")) {
                Quote q = adapter.quote(asset, 250_000);
                T.eq(asset, q.asset());
                T.eq(q.quoteId(), Sanitizer.quoteId(q.quoteId()));
                T.check(q.assetUnits() > 0, "units must be positive");
                T.check(q.expiresTs() > NOW && q.expiresTs() <= NOW + 600_000, "expiry out of range");
                T.eq(new Settlement(q.quoteId(), true), adapter.settle(q.quoteId(), REF));
            }
        });

        t.test("fixed rate: 4000.00 fiat buys 100 USDT (100 000 000 micro units)", () -> {
            CryptoGatewayAdapter adapter = new CryptoGatewayAdapter(new SimulatedCryptoApi(() -> NOW), () -> NOW);
            T.eq(100_000_000L, adapter.quote("USDT", 400_000).assetUnits());
        });

        t.test("the adapter translates calls into the adaptee's own format", () -> {
            List<String> seen = new ArrayList<>();
            ThirdPartyCryptoApi api = (method, args) -> {
                seen.add(method + "|" + args);
                return method.equals("quote") ? "OK;id=" + ID + ";units=42;exp=" + (NOW + 1000)
                        : "OK;id=" + ID + ";status=REJECTED";
            };
            CryptoGatewayAdapter adapter = new CryptoGatewayAdapter(api, () -> NOW);
            T.eq(new Quote(ID, "ETH", 42, NOW + 1000), adapter.quote("ETH", 999));
            T.eq(new Settlement(ID, false), adapter.settle(ID, REF));
            T.eq(List.of("quote|asset=ETH;fiat=999", "settle|id=" + ID + ";ref=" + REF), seen);
        });

        t.test("invalid caller input never reaches the adaptee", () -> {
            List<String> seen = new ArrayList<>();
            CryptoGatewayAdapter adapter = new CryptoGatewayAdapter((m, a) -> {
                seen.add(m);
                return "OK";
            }, () -> NOW);
            badRequest(() -> adapter.quote("DOGE", 100));
            badRequest(() -> adapter.quote("BTC;fiat=1", 100));
            badRequest(() -> adapter.quote("BTC", 0));
            badRequest(() -> adapter.quote("BTC", 1_000_000_001L));
            badRequest(() -> adapter.settle("not-hex", REF));
            badRequest(() -> adapter.settle(ID, "x;id=" + ID));
            badRequest(() -> adapter.settle(ID, null));
            T.eq(List.of(), seen);
        });

        t.test("every malformed quote reply is rejected as BAD_REPLY", () -> {
            String exp = Long.toString(NOW + 1000);
            List<String> bad = List.of(
                    "", "OK", "garbage", "<html>502</html>", "OK;", "ok;id=" + ID + ";units=1;exp=" + exp,
                    "OK;id=" + ID + ";units=1",                              // field missing
                    "OK;id=" + ID + ";units=1;exp=" + exp + ";extra=1",      // field too many
                    "OK;id=" + ID + ";units=1;exp=" + exp + ";units=2",      // duplicate field
                    "OK;units=1;id=" + ID + ";exp=" + exp + ";",             // trailing separator
                    "OK;id=" + ID.toUpperCase() + ";units=1;exp=" + exp,     // id not lower hex
                    "OK;id=abc;units=1;exp=" + exp,                          // id too short
                    "OK;id=" + ID + "' OR '1'='1;units=1;exp=" + exp,        // injection in id
                    "OK;id=" + ID + ";units=0;exp=" + exp,                   // zero units
                    "OK;id=" + ID + ";units=-5;exp=" + exp,                  // negative units
                    "OK;id=" + ID + ";units=1e9;exp=" + exp,                 // not an integer
                    "OK;id=" + ID + ";units=9999999999999999999999;exp=" + exp, // overflow
                    "OK;id=" + ID + ";units=1000000000000000001;exp=" + exp, // above the bound
                    "OK;id=" + ID + ";units=1;exp=" + (NOW - 1),             // already expired
                    "OK;id=" + ID + ";units=1;exp=" + (NOW + 600_001),       // too far ahead
                    "OK;id=" + ID + ";units=1;exp=soon",
                    "OK;id=" + ID + ";units=1;exp",                          // no '='
                    "OK;id=" + ID + ";units=1;exp=" + exp + "\u0000",        // control character
                    "OK;id=" + ID + ";units=1;exp=" + exp + ";pad=" + "x".repeat(600)); // oversized
            for (String reply : bad) {
                CryptoGatewayAdapter adapter = new CryptoGatewayAdapter((m, a) -> reply, () -> NOW);
                expect(CryptoException.Code.BAD_REPLY, () -> adapter.quote("BTC", 100));
            }
            CryptoGatewayAdapter nullReply = new CryptoGatewayAdapter((m, a) -> null, () -> NOW);
            expect(CryptoException.Code.BAD_REPLY, () -> nullReply.quote("BTC", 100));
        });

        t.test("every malformed settle reply is rejected as BAD_REPLY", () -> {
            String other = "f".repeat(32);
            List<String> bad = List.of(
                    "", "OK", "OK;id=" + ID, "OK;status=CONFIRMED", "OK;id=" + ID + ";status=MAYBE",
                    "OK;id=" + ID + ";status=confirmed", "OK;id=" + ID + ";status=CONFIRMED;x=1",
                    "OK;id=" + other + ";status=CONFIRMED",                  // answers a different quote
                    "OK;id=" + ID + ";status=CONFIRMED\r", "x".repeat(100_000));
            for (String reply : bad) {
                CryptoGatewayAdapter adapter = new CryptoGatewayAdapter((m, a) -> reply, () -> NOW);
                expect(CryptoException.Code.BAD_REPLY, () -> adapter.settle(ID, REF));
            }
        });

        t.test("an adaptee error or exception becomes REMOTE_ERROR without its text", () -> {
            CryptoGatewayAdapter refusing = new CryptoGatewayAdapter((m, a) -> "ERR;<b>secret stack trace</b>", () -> NOW);
            CryptoException e = expect(CryptoException.Code.REMOTE_ERROR, () -> refusing.quote("BTC", 100));
            T.check(!e.getMessage().contains("secret"), "adaptee text leaked: " + e.getMessage());
            CryptoGatewayAdapter throwing = new CryptoGatewayAdapter((m, a) -> {
                throw new IllegalStateException("secret internal state");
            }, () -> NOW);
            e = expect(CryptoException.Code.REMOTE_ERROR, () -> throwing.settle(ID, REF));
            T.check(!e.getMessage().contains("secret"), "adaptee text leaked: " + e.getMessage());
        });

        t.test("simulated provider: a quote settles once, unknown and expired quotes are refused", () -> {
            AtomicLong clock = new AtomicLong(NOW);
            CryptoGatewayAdapter adapter = new CryptoGatewayAdapter(new SimulatedCryptoApi(clock::get), clock::get);
            Quote q = adapter.quote("BTC", 5_000_000);
            T.eq(true, adapter.settle(q.quoteId(), REF).confirmed());
            expect(CryptoException.Code.REMOTE_ERROR, () -> adapter.settle(q.quoteId(), REF));
            expect(CryptoException.Code.REMOTE_ERROR, () -> adapter.settle(ID, REF));
            Quote late = adapter.quote("BTC", 5_000_000);
            clock.set(late.expiresTs());
            expect(CryptoException.Code.REMOTE_ERROR, () -> adapter.settle(late.quoteId(), REF));
            // An amount too small to buy one unit is refused, not rounded to zero.
            expect(CryptoException.Code.REMOTE_ERROR, () -> adapter.quote("BTC", 1));
        });

        t.test("simulated provider fault modes are contained by the adapter", () -> {
            SimulatedCryptoApi api = new SimulatedCryptoApi(() -> NOW);
            CryptoGatewayAdapter adapter = new CryptoGatewayAdapter(api, () -> NOW);
            api.setFault(SimulatedCryptoApi.Fault.GARBAGE);
            expect(CryptoException.Code.BAD_REPLY, () -> adapter.quote("BTC", 5_000_000));
            api.setFault(SimulatedCryptoApi.Fault.OVERSIZE);
            expect(CryptoException.Code.BAD_REPLY, () -> adapter.quote("BTC", 5_000_000));
            api.setFault(SimulatedCryptoApi.Fault.ERROR);
            expect(CryptoException.Code.REMOTE_ERROR, () -> adapter.quote("BTC", 5_000_000));
            api.setFault(SimulatedCryptoApi.Fault.OK);
            T.eq("BTC", adapter.quote("BTC", 5_000_000).asset());
        });
    }

    private static void badRequest(T.ThrowingRunnable body) {
        expect(CryptoException.Code.BAD_REQUEST, body);
    }

    private static CryptoException expect(CryptoException.Code code, T.ThrowingRunnable body) {
        CryptoException e = T.throwsEx(CryptoException.class, body);
        T.eq(code, e.code());
        return e;
    }
}
