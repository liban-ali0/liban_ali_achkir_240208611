package tr.smartcity.crypto;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import tr.smartcity.crypto.CryptoException.Code;

/**
 * Adapter pattern, role Adapter: offers the typed {@link CryptoPaymentProvider}
 * (Target) on top of the stringly-typed {@link ThirdPartyCryptoApi} (Adaptee).
 * It trusts nothing the adaptee returns: the raw reply and every field in it go
 * through {@link Sanitizer}, and anything unexpected becomes a CryptoException.
 */
public final class CryptoGatewayAdapter implements CryptoPaymentProvider {
    private final ThirdPartyCryptoApi api;
    private final LongSupplier clockMs;

    /** Wraps the given adaptee; clockMs gives epoch milliseconds for expiry checks. */
    public CryptoGatewayAdapter(ThirdPartyCryptoApi api, LongSupplier clockMs) {
        this.api = api;
        this.clockMs = clockMs;
    }

    /** Requests a quote; the adaptee's id, amount and expiry are validated before use. */
    @Override
    public Quote quote(String asset, long fiatMinor) {
        try {
            Sanitizer.asset(asset);
            Sanitizer.fiatMinor(fiatMinor);
        } catch (IllegalArgumentException e) {
            throw new CryptoException(Code.BAD_REQUEST, e.getMessage());
        }
        Map<String, String> f = call("quote", "asset=" + asset + ";fiat=" + fiatMinor, Set.of("id", "units", "exp"));
        try {
            return new Quote(Sanitizer.quoteId(f.get("id")), asset,
                    Sanitizer.assetUnits(Sanitizer.number(f.get("units"))),
                    Sanitizer.expiry(Sanitizer.number(f.get("exp")), clockMs.getAsLong()));
        } catch (IllegalArgumentException e) {
            throw new CryptoException(Code.BAD_REPLY, e.getMessage());
        }
    }

    /** Settles a quote; the reply must name the same quote and a known status. */
    @Override
    public Settlement settle(String quoteId, String txRef) {
        try {
            Sanitizer.quoteId(quoteId);
            Sanitizer.txRef(txRef);
        } catch (IllegalArgumentException e) {
            throw new CryptoException(Code.BAD_REQUEST, e.getMessage());
        }
        Map<String, String> f = call("settle", "id=" + quoteId + ";ref=" + txRef, Set.of("id", "status"));
        String status = f.get("status");
        if (!quoteId.equals(f.get("id")) || !(status.equals("CONFIRMED") || status.equals("REJECTED"))) {
            throw new CryptoException(Code.BAD_REPLY, "invalid settlement");
        }
        return new Settlement(quoteId, status.equals("CONFIRMED"));
    }

    /**
     * Calls the adaptee and parses {@code OK;key=value;...} into exactly the
     * expected fields. The arguments are already validated, so they cannot
     * contain the separators of the vendor format.
     */
    private Map<String, String> call(String method, String args, Set<String> expected) {
        String raw;
        try {
            raw = api.call(method, args);
        } catch (RuntimeException e) {
            throw new CryptoException(Code.REMOTE_ERROR, "provider call failed");
        }
        try {
            String[] parts = Sanitizer.reply(raw).split(";", -1);
            if (parts[0].equals("ERR")) {
                // The provider's reason is untrusted text and is deliberately dropped.
                throw new CryptoException(Code.REMOTE_ERROR, "provider refused");
            }
            if (!parts[0].equals("OK")) {
                throw new IllegalArgumentException("invalid status");
            }
            Map<String, String> fields = new HashMap<>();
            for (int i = 1; i < parts.length; i++) {
                int eq = parts[i].indexOf('=');
                String key = eq < 0 ? "" : parts[i].substring(0, eq);
                if (!expected.contains(key) || fields.put(key, parts[i].substring(eq + 1)) != null) {
                    throw new IllegalArgumentException("unexpected field");
                }
            }
            if (fields.size() != expected.size()) {
                throw new IllegalArgumentException("missing field");
            }
            return fields;
        } catch (IllegalArgumentException e) {
            throw new CryptoException(Code.BAD_REPLY, e.getMessage());
        }
    }
}
