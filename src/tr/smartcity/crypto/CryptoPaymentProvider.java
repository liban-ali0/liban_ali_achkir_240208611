package tr.smartcity.crypto;

/**
 * Adapter pattern, role Target: the clean, typed interface the bank uses for
 * crypto payments. Every failure is a {@link CryptoException}.
 */
public interface CryptoPaymentProvider {
    /**
     * A price offer: assetUnits of the asset's smallest unit pay for the
     * requested fiat amount until expiresTs (epoch milliseconds).
     */
    record Quote(String quoteId, String asset, long assetUnits, long expiresTs) {
    }

    /** Outcome of settling a quote; confirmed is false if the provider rejected the transfer. */
    record Settlement(String quoteId, boolean confirmed) {
    }

    /** Asks what paying fiatMinor (fiat in minor units) costs in the given asset. */
    Quote quote(String asset, long fiatMinor);

    /** Settles a quote against the customer's transfer reference. */
    Settlement settle(String quoteId, String txRef);
}
